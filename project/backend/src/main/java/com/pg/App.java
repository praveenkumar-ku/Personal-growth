package com.pg;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;
import org.springframework.boot.*;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@SpringBootApplication
@RestController
@RequestMapping("/api")
public class App {
    record Login(String email, String password) {}
    record Item(String id, int module, String day, String title, String status, int amount, long updated, int deleted) {}
    private final JdbcTemplate db;
    private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder();
    public App(JdbcTemplate db) { this.db = db; }
    public static void main(String[] args) { SpringApplication.run(App.class, args); }

    @PostMapping("/register")
    public Map<String, String> register(@RequestBody Login r) {
        if (r.email() == null || !r.email().contains("@") || r.email().length() > 190
                || r.password() == null || r.password().length() < 8 || r.password().length() > 64) throw fail(HttpStatus.BAD_REQUEST);
        try {
            db.update("INSERT INTO users(email,password) VALUES(?,?)", r.email().toLowerCase(Locale.ROOT), bcrypt.encode(r.password()));
        } catch (org.springframework.dao.DuplicateKeyException e) { throw fail(HttpStatus.CONFLICT); }
        return login(r);
    }

    @PostMapping("/login")
    public Map<String, String> login(@RequestBody Login r) {
        if (r.email() == null || r.password() == null) throw fail(HttpStatus.BAD_REQUEST);
        var rows = db.queryForList("SELECT id,password FROM users WHERE email=?", r.email().toLowerCase(Locale.ROOT));
        if (rows.isEmpty() || !bcrypt.matches(r.password(), (String) rows.get(0).get("password"))) throw fail(HttpStatus.UNAUTHORIZED);
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        String token = HexFormat.of().formatHex(raw);
        db.update("INSERT INTO tokens VALUES(?,?,?)", hash(token), rows.get(0).get("id"), System.currentTimeMillis() + 2592000000L);
        return Map.of("token", token);
    }

    @Transactional
    @PostMapping("/sync")
    public List<Map<String, Object>> sync(@RequestHeader(value = "Authorization", defaultValue = "") String auth, @RequestBody List<Item> items) {
        var ids = db.queryForList("SELECT user_id FROM tokens WHERE token=? AND expires>?", Long.class,
                hash(auth.replace("Bearer ", "")), System.currentTimeMillis());
        if (ids.isEmpty()) throw fail(HttpStatus.UNAUTHORIZED);
        long user = ids.get(0);
        if (items.size() > 5000) throw fail(HttpStatus.PAYLOAD_TOO_LARGE);
        for (Item i : items) {
            if (i.id() == null || i.day() == null || i.title() == null || i.status() == null
                    || i.module() < 0 || i.module() > 4 || i.amount() < 0) throw fail(HttpStatus.BAD_REQUEST);
            // newest edit wins; "updated" must be assigned last
            db.update("INSERT INTO activities VALUES(?,?,?,?,?,?,?,?,?) ON DUPLICATE KEY UPDATE "
                    + "module=IF(VALUES(updated)>updated,VALUES(module),module),day=IF(VALUES(updated)>updated,VALUES(day),day),"
                    + "title=IF(VALUES(updated)>updated,VALUES(title),title),status=IF(VALUES(updated)>updated,VALUES(status),status),"
                    + "amount=IF(VALUES(updated)>updated,VALUES(amount),amount),deleted=IF(VALUES(updated)>updated,VALUES(deleted),deleted),"
                    + "updated=GREATEST(updated,VALUES(updated))",
                    user, i.id(), i.module(), i.day(), i.title(), i.status(), i.amount(), i.updated(), i.deleted());
        }
        return db.queryForList("SELECT id,module,day,title,status,amount,updated,deleted FROM activities WHERE user_id=?", user);
    }

    private static ResponseStatusException fail(HttpStatus s) { return new ResponseStatusException(s); }
    private static String hash(String t) {
        try { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(t.getBytes(StandardCharsets.UTF_8))); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
}
