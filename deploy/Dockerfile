FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /app
COPY pom.xml .
COPY src ./src
RUN mvn -q -B clean package -DskipTests

FROM eclipse-temurin:21-jre-alpine
WORKDIR /app
COPY --from=build /app/target/*.jar app.jar
RUN adduser -D -H -u 10001 app && mkdir keys && chown app keys
USER app
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
