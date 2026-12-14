// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.database;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.Reader;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Properties;

import org.dogtagpki.acme.ACMEAuthorization;
import org.dogtagpki.acme.ACMEChallenge;
import org.junit.jupiter.api.Test;

/**
 * Tests PostgreSQL publication of authorization status after challenge writes.
 *
 * The real update method loads the shipped SQL. JDBC doubles record statement
 * order and inject a challenge-write failure, which must prevent publication
 * of valid authorization status. These tests do not use a PostgreSQL server
 * or exercise schema migration or storage of CAA order-problem details.
 */
class CAAPostgreSQLDatabaseTest {

    @Test
    void authorizationStatusRequiresCompleteChallengeWrites() throws Exception {
        for (boolean fail : new boolean[] {false, true}) {
            Fixture fixture = new Fixture();
            fixture.failChallenge = fail;
            ACMEChallenge challenge = new ACMEChallenge();
            challenge.setID("challenge-1");
            challenge.setType("dns-01");
            challenge.setStatus("valid");
            challenge.setValidationTime(new Date(1));
            ACMEAuthorization authorization = new ACMEAuthorization();
            authorization.setID("authz-1");
            authorization.setStatus("valid");
            authorization.setChallenges(List.of(challenge));
            if (fail) {
                assertThrows(SQLException.class, () -> fixture.database.updateAuthorization(authorization));
                assertEquals(List.of("removeAuthorizationChallenges", "addAuthorizationChallenges"),
                        fixture.executed);
            } else {
                fixture.database.updateAuthorization(authorization);
                assertEquals(List.of("removeAuthorizationChallenges", "addAuthorizationChallenges",
                        "updateAuthorization"), fixture.executed);
            }
        }
    }

    /** Record the shipped statements without simulating a SQL engine. */
    private static class Fixture {
        final Properties statements = new Properties();
        final List<String> executed = new ArrayList<>();
        boolean failChallenge;
        final PostgreSQLDatabase database = new PostgreSQLDatabase() {
            @Override
            public void connect() {
            }
        };

        Fixture() throws Exception {
            try (Reader reader = Files.newBufferedReader(Path.of("database/postgresql/statements.conf"))) {
                statements.load(reader);
            }
            database.statements = statements;
            database.connection = (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                        if ("prepareStatement".equals(method.getName())) {
                            return statement((String) args[0]);
                        }
                        throw new AssertionError("Unexpected connection method: " + method.getName());
                    });
        }

        private PreparedStatement statement(String sql) {
            String operation = null;
            for (String name : statements.stringPropertyNames()) {
                if (sql.equals(statements.getProperty(name))) {
                    operation = name;
                    break;
                }
            }
            final String name = operation;
            return (PreparedStatement) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[] {PreparedStatement.class}, (proxy, method, args) -> {
                        switch (method.getName()) {
                            case "setString":
                            case "setTimestamp":
                                return null;
                            case "executeUpdate":
                                executed.add(name);
                                if (failChallenge && "addAuthorizationChallenges".equals(name)) {
                                    throw new SQLException("Challenge write failed");
                                }
                                return 1;
                            case "close":
                                return null;
                            default:
                                throw new AssertionError("Unexpected statement method: " + method.getName());
                        }
                    });
        }
    }
}
