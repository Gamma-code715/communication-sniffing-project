"""Tests for the Wi-Fi scan + WPA2 offline cracker (wpa_crack.py, wifi_access.py).

No live Wi-Fi: the cracker runs against GENERATED handshakes (Windows can't capture one), and the
netsh parsers run against captured sample output. Crack tests pass a tiny word list so the PBKDF2
work stays well under a second.
"""
import hashlib
import unittest

import wifi_access
import wpa_crack

SAMPLE_NETWORKS = """
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : MyHotspot
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 92%
         Radio type         : 802.11n
         Channel            : 6
    BSSID 2                 : aa:bb:cc:dd:ee:00
         Signal             : 40%

SSID 2 : CoffeeShop
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 55%
         Channel            : 11
"""

SAMPLE_INTERFACES = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel Wireless
    State                  : connected
    SSID                   : MyHotspot
    BSSID                  : aa:bb:cc:dd:ee:ff
    Signal                 : 90%
"""


class TestWpaCrypto(unittest.TestCase):
    def test_1_pmk_matches_the_standard_kdf(self):
        # The PMK must be exactly PBKDF2-HMAC-SHA1(password, ssid, 4096, 32 bytes) per IEEE 802.11i.
        pmk = wpa_crack.derive_pmk("MyHotspot", "Summer2024!")
        ref = hashlib.pbkdf2_hmac("sha1", b"Summer2024!", b"MyHotspot", 4096, 32)
        self.assertEqual(pmk, ref)
        self.assertEqual(len(pmk), 32)

    def test_2_ptk_is_64_bytes_and_symmetric_in_mac_nonce_order(self):
        pmk = wpa_crack.derive_pmk("net", "pw")
        a, c = b"\x01" * 6, b"\x02" * 6
        an, sn = b"\x03" * 32, b"\x04" * 32
        ptk = wpa_crack.derive_ptk(pmk, a, c, an, sn)
        self.assertEqual(len(ptk), 64)
        # both ends sort MACs/nonces, so swapping AP<->client yields the same PTK
        self.assertEqual(ptk, wpa_crack.derive_ptk(pmk, c, a, sn, an))

    def test_3_generated_handshake_verifies_only_with_the_right_password(self):
        hs = wpa_crack.generate_handshake("MyHotspot", "Summer2024!")
        self.assertTrue(wpa_crack.verify(hs, "Summer2024!"))
        self.assertFalse(wpa_crack.verify(hs, "Summer2023!"))
        self.assertFalse(wpa_crack.verify(hs, "wrong"))


class TestWpaCrack(unittest.TestCase):
    def test_4_cracks_a_plain_dictionary_password(self):
        hs = wpa_crack.generate_handshake("Home", "password123")
        self.assertEqual(wpa_crack.crack(hs, ["letmein", "password", "admin"]), "password123")

    def test_5_cracks_a_realistic_password_with_rules(self):
        # 'Summer2024!' isn't in any word list, but rules reach it from the base word 'summer'.
        hs = wpa_crack.generate_handshake("Home", "Summer2024!")
        self.assertEqual(wpa_crack.crack(hs, ["winter", "summer"]), "Summer2024!")

    def test_6_fails_on_a_password_not_derivable_from_the_list(self):
        hs = wpa_crack.generate_handshake("Home", "xQ7!zP0mn93Ss-rand")
        self.assertIsNone(wpa_crack.crack(hs, ["password", "summer", "admin"]))

    def test_7_rules_cover_the_expected_mutations(self):
        self.assertIn("Summer2024!", set(wpa_crack.mutations("summer")))
        self.assertIn("password123", set(wpa_crack.mutations("password")))
        self.assertIn("p455w0rd", set(wpa_crack.mutations("password")))   # leet form (a->4, s->5, o->0)

    def test_8_bundled_wordlist_exists_and_has_the_demo_bases(self):
        words = set(wpa_crack.iter_words(wpa_crack.bundled_wordlist()))
        self.assertIn("summer", words)
        self.assertIn("password", words)

    def test_9_should_stop_cancels_the_search(self):
        hs = wpa_crack.generate_handshake("Home", "password123")
        self.assertIsNone(wpa_crack.crack(hs, ["password"], should_stop=lambda: True))

    def test_14_mask_parse_and_keyspace(self):
        self.assertEqual(wpa_crack.mask_keyspace("sos?d?d"), 100)          # two digit positions
        self.assertEqual(wpa_crack.mask_keyspace("?l?l"), 26 * 26)
        sets = wpa_crack.parse_mask("a?d")
        self.assertEqual(sets[0], "a")
        self.assertEqual(len(sets[1]), 10)
        self.assertEqual(wpa_crack.parse_mask("??"), ["?"])                # ?? = a literal '?'
        self.assertRaises(ValueError, wpa_crack.parse_mask, "a?z")         # unknown ?x token
        self.assertRaises(ValueError, wpa_crack.parse_mask, "ab?")         # dangling '?'

    def test_15_mask_cracks_a_structured_password_the_dict_misses(self):
        # 'sos42' is sos + 2 digits: not a word-plus-rule-suffix, so the dictionary can't reach it,
        # but a mask brute-forces it (the sos######## case the user asked about, in miniature).
        hs = wpa_crack.generate_handshake("Home", "sos42")
        self.assertIsNone(wpa_crack.crack(hs, ["sos", "password"]))        # dictionary + rules cannot
        self.assertEqual(wpa_crack.crack_mask(hs, "sos?d?d"), "sos42")     # mask (100 candidates) can
        self.assertIsNone(wpa_crack.crack_mask(hs, "zzz?d?d", max_candidates=20))  # wrong prefix, capped


class TestHashcatExport(unittest.TestCase):
    def test_10_hc22000_line_has_the_right_shape(self):
        hs = wpa_crack.generate_handshake("MyHotspot", "Summer2024!")
        line = wpa_crack.export_hc22000(hs)
        fields = line.split("*")
        self.assertEqual(len(fields), 9)
        self.assertEqual(fields[0], "WPA")
        self.assertEqual(fields[1], "02")
        self.assertEqual(fields[2], hs.mic.hex())                         # MIC (32 hex chars)
        self.assertEqual(len(fields[2]), 32)
        self.assertEqual(fields[3], hs.ap_mac.hex())
        self.assertEqual(fields[5], "MyHotspot".encode("utf-8").hex())    # ESSID in hex
        self.assertEqual(fields[6], hs.anonce.hex())


class TestNetshParsing(unittest.TestCase):
    def test_11_parse_networks_reads_ssids_and_first_bssid(self):
        nets = wifi_access.parse_networks(SAMPLE_NETWORKS)
        self.assertEqual([n.ssid for n in nets], ["MyHotspot", "CoffeeShop"])
        self.assertEqual(nets[0].auth, "WPA2-Personal")
        self.assertEqual(nets[0].encryption, "CCMP")
        self.assertEqual(nets[0].bssid, "aa:bb:cc:dd:ee:ff")             # first BSSID only
        self.assertEqual(nets[0].signal, "92%")                          # first BSSID's signal
        self.assertEqual(nets[0].channel, "6")
        self.assertEqual(nets[1].auth, "Open")

    def test_12_parse_interfaces_reads_state_and_ssid(self):
        info = wifi_access.parse_interfaces(SAMPLE_INTERFACES)
        self.assertEqual(info.get("State"), "connected")
        self.assertEqual(info.get("SSID"), "MyHotspot")
        self.assertEqual(info.get("BSSID"), "aa:bb:cc:dd:ee:ff")

    def test_13_profile_xml_escapes_and_embeds_credentials(self):
        xml = wifi_access._profile_xml("My&Net", "p<a>ss")
        self.assertIn("<name>My&amp;Net</name>", xml)
        self.assertIn("<keyMaterial>p&lt;a&gt;ss</keyMaterial>", xml)
        self.assertIn("WPA2PSK", xml)


if __name__ == "__main__":
    unittest.main()
