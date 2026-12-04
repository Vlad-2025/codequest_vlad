# The jar is built on the host (./gradlew :server:installDist) so Docker never runs Gradle:
# reuses your Gradle cache and keeps RAM use low on an 8 GB laptop.
FROM eclipse-temurin:21-jre

RUN groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app \
 && mkdir /data && chown app:app /data && chmod 700 /data

COPY build/install/server/lib /opt/server/lib

# Host files may be private (umask 077). Make the jars root-owned and world-readable, not
# writable: the app user can load the code but never change it. Then check nothing is missing.
RUN chown -R root:root /opt/server && chmod -R u=rwX,go=rX /opt/server \
 && for jar in kotlin-stdlib ktor-server-core postgresql flyway-core logback-classic bcpkix-jdk18on angus-mail; do \
      ls /opt/server/lib/${jar}-*.jar >/dev/null 2>&1 \
        || { echo "MISSING ${jar}*.jar in server/build/install/server/lib"; exit 1; }; \
    done

USER app
EXPOSE 8080
# Start Java directly with every jar in lib/ (no generated start script).
ENTRYPOINT ["java", "-Xmx256m", "-XX:+UseSerialGC", "-XX:+ExitOnOutOfMemoryError", \
            "-cp", "/opt/server/lib/*", "dev.securetasks.server.MainKt"]
