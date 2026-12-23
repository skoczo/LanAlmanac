package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.fingerprint.SimilarityEngine;
import com.gnm.model.FingerprintVector;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;
import net.jqwik.api.constraints.IntRange;

class SubnetFilterAndSimilarityPropertyTest {

    private final SimilarityEngine similarityEngine = new SimilarityEngine();

    @Property
    void ipsInsideCidr24AlwaysMatch(@ForAll @IntRange(min = 0, max = 255) int lastOctet) {
        assertTrue(SubnetFilter.matchesCidr("192.168.10." + lastOctet, "192.168.10.0/24"));
    }

    @Property
    void ipsInTenPrefixNeverMatch19216810Slash24(
            @ForAll @IntRange(min = 0, max = 255) int b,
            @ForAll @IntRange(min = 0, max = 255) int c,
            @ForAll @IntRange(min = 0, max = 255) int d) {
        assertFalse(SubnetFilter.matchesCidr("10." + b + "." + c + "." + d, "192.168.10.0/24"));
    }

    @Property
    void arbitraryGarbageIpNeverThrows(@ForAll String arbitraryIp) {
        SubnetFilter.matchesCidr(arbitraryIp, "192.168.10.0/24");
    }

    @Provide
    Arbitrary<FingerprintVector> vectors() {
        Arbitrary<String> dhcp55 = Arbitraries.of("1,3,6,15", "1,3,6,28,51", null);
        Arbitrary<String> dhcp60 = Arbitraries.of("udhcp", "MSFT 5.0", null);
        Arbitrary<String> http = Arbitraries.of("nginx/1.24", "Apache", null);
        Arbitrary<String> ssh = Arbitraries.of("SHA256:abc", "SHA256:xyz", null);
        return Combinators.combine(dhcp55, dhcp60, http, ssh)
                .as(
                        (d55, d60, h, s) -> {
                            FingerprintVector fv = new FingerprintVector();
                            fv.dhcpOption55 = d55;
                            fv.dhcpOption60 = d60;
                            fv.httpServerHeader = h;
                            fv.sshHostKeys = s == null ? null : java.util.List.of(s);
                            return fv;
                        });
    }

    @Property
    void similarityScoreIsBoundedAndSymmetric(
            @ForAll("vectors") FingerprintVector a, @ForAll("vectors") FingerprintVector b) {
        double ab = similarityEngine.calculateSimilarity(a, b).score;
        double ba = similarityEngine.calculateSimilarity(b, a).score;
        assertTrue(ab >= 0.0 && ab <= 1.0, "Score out of [0,1]: " + ab);
        assertTrue(Math.abs(ab - ba) < 1e-9, "Similarity must be symmetric: " + ab + " vs " + ba);
    }
}
