// Copyright Red Hat, Inc.
// SPDX-License-Identifier: GPL-2.0-or-later

package org.dogtagpki.acme.database;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.dogtagpki.acme.ACMEAuthorization;
import org.dogtagpki.acme.ACMEChallenge;
import org.dogtagpki.acme.ACMEIdentifier;
import org.junit.jupiter.api.Test;

import netscape.ldap.LDAPAttribute;
import netscape.ldap.LDAPEntry;
import netscape.ldap.LDAPModificationSet;

/**
 * Tests LDAP publication of challenge evidence before authorization status.
 *
 * Real LDAPDatabase readers and writers operate on recorded LDAP entries.
 * Challenge replacement must finish before publishing valid status; a failed
 * challenge write must leave the authorization pending. The tests also check
 * that the status modification targets the authorization, not a challenge.
 * No live directory server is used.
 */
class CAALDAPPublicationTest {

    @Test
    void authorizationStatusFollowsChallengeReplacement() throws Exception {
        RecordingDatabase database = new RecordingDatabase();
        ACMEAuthorization authorization = authorization();
        database.addAuthorization(authorization);
        database.events.clear();
        authorization.setStatus("valid");
        database.updateAuthorization(authorization);
        assertEquals(List.of("delete-challenge", "add-challenge", "publish-valid"), database.events);
        assertEquals("valid", database.getAuthorization("authz-1").getStatus());
    }

    @Test
    void challengeWriteFailureLeavesAuthorizationPending() throws Exception {
        RecordingDatabase database = new RecordingDatabase();
        ACMEAuthorization authorization = authorization();
        database.addAuthorization(authorization);
        database.events.clear();
        database.failChallenge = true;
        authorization.setStatus("valid");
        assertThrows(IllegalStateException.class, () -> database.updateAuthorization(authorization));
        assertEquals(List.of("delete-challenge", "add-challenge"), database.events);
        assertEquals("pending", database.getAuthorization("authz-1").getStatus());
    }

    private ACMEAuthorization authorization() {
        ACMEChallenge challenge = new ACMEChallenge();
        challenge.setID("challenge-1");
        challenge.setAuthzID("authz-1");
        challenge.setType("dns-01");
        challenge.setStatus("valid");
        challenge.setToken("token");
        ACMEAuthorization authorization = new ACMEAuthorization();
        authorization.setID("authz-1");
        authorization.setAccountID("account-1");
        authorization.setCreationTime(new Date(1));
        authorization.setIdentifier(new ACMEIdentifier("dns", "www.example.com"));
        authorization.setStatus("pending");
        authorization.setChallenges(List.of(challenge));
        return authorization;
    }

    private static class RecordingDatabase extends LDAPDatabase {
        final Map<String, LDAPEntry> entries = new HashMap<>();
        final List<String> events = new ArrayList<>();
        boolean failChallenge;

        RecordingDatabase() {
            baseDN = "dc=example,dc=test";
        }

        @Override
        void ldapAdd(LDAPEntry entry) {
            if (entry.getAttribute(ATTR_CHALLENGE_ID) != null) {
                events.add("add-challenge");
                if (failChallenge) {
                    throw new IllegalStateException("Challenge write failed");
                }
            }
            entries.put(entry.getDN(), entry);
        }

        @Override
        LDAPEntry ldapGet(String dn) {
            return entries.get(dn);
        }

        @Override
        void ldapDelete(String dn, OnNoSuchObject action) {
            events.add("delete-challenge");
            entries.remove(dn);
        }

        @Override
        void ldapModify(String dn, LDAPModificationSet changes) {
            assertEquals(ATTR_AUTHORIZATION_ID + "=authz-1," + RDN_AUTHORIZATION + "," + baseDN, dn);
            events.add("publish-valid");
            LDAPEntry entry = entries.get(dn);
            for (int i = 0; i < changes.size(); i++) {
                LDAPAttribute attribute = changes.elementAt(i).getAttribute();
                entry.getAttributeSet().remove(attribute.getName());
                if (attribute.size() > 0) {
                    entry.getAttributeSet().add(attribute);
                }
            }
        }

        @Override
        List<LDAPEntry> ldapSearch(String base, String filter) {
            List<LDAPEntry> found = new ArrayList<>();
            for (LDAPEntry entry : entries.values()) {
                if (entry.getDN().endsWith("," + base)) {
                    found.add(entry);
                }
            }
            return found;
        }
    }
}
