FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /src
COPY . .
RUN mvn -q -B package
FROM eclipse-temurin:17-jre
COPY --from=build /src/target/server.jar /server.jar
CMD ["java","-jar","/server.jar"]
