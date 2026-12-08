"""Tests for the provenance engine (synthetic fixtures only).

All file/app names here are invented (alpha/beta/gamma...); nothing
comes from any device image. The tests pin the DESIGN.md §7 rules:
image-table ground truth wins, \\NAND path alone never decides,
registry records force USER_ADDED, timestamps never decide alone,
and no-image-table means never SHIPPED.
"""

import hashlib
import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from wince_analyzer.extract.model import (  # noqa: E402
    ImageFile, ImageFileTableEntry, InMemoryImageFileTable, Module,
    ProvenanceClass, RegistryInstallRecord, RegistryKey, RegistryValue,
)
from wince_analyzer.extract.provenance import (  # noqa: E402
    build_provenance_map, classify_file, records_from_registry,
)

BUILD = datetime(2020, 1, 10, 12, 0, 0)
LATER = datetime(2021, 5, 4, 12, 0, 0)


def _f(path, size=100, sha=None, modified=None):
    return ImageFile(path=path, size=size, sha256=sha, modified=modified)


def _table(*entries):
    return InMemoryImageFileTable(
        [ImageFileTableEntry(path=p, size=s, sha256=h, source_kind="ROM-TOC")
         for p, s, h in entries], source_kind="ROM-TOC")


class TestGroundTruth(unittest.TestCase):
    def test_image_table_match_by_hash_is_shipped_anywhere(self):
        sha = hashlib.sha256(b"sys").hexdigest()
        table = _table(("syslib.dll", 100, sha))
        # Same file found under the mixed flash area: still SHIPPED.
        dec = classify_file(_f("\\NAND\\syslib.dll", 100, sha), table)
        self.assertEqual(dec.classification, ProvenanceClass.SHIPPED)
        self.assertIn("image-table:ROM-TOC:hash", dec.evidence)
        self.assertTrue(dec.in_kit)

    def test_image_table_match_by_name_size_when_no_hash(self):
        table = _table(("helper.dll", 100, None))
        dec = classify_file(_f("\\Windows\\helper.dll", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.SHIPPED)
        self.assertEqual(dec.match_strength, "name-size")

    def test_hash_mismatch_is_not_a_match(self):
        table = _table(("helper.dll", 100, hashlib.sha256(b"a").hexdigest()))
        dec = classify_file(
            _f("\\Windows\\helper.dll", 100,
               hashlib.sha256(b"b").hexdigest()), table)
        self.assertNotEqual(dec.classification, ProvenanceClass.SHIPPED)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)

    def test_rom_only_table_entry_listed_shipped(self):
        table = _table(("romonly.dll", 50, None))
        doc = build_provenance_map([], [], image_table=table)
        self.assertEqual(doc["counts"]["shipped"], 1)
        row = doc["files"][0]
        self.assertEqual(row["class"], "SHIPPED")
        self.assertIn("fs-vs-image:rom-only", row["evidence"])


class TestNandProblem(unittest.TestCase):
    def test_nand_absent_from_table_is_unknown_not_user(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\NAND\\userfile.dat", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)
        self.assertIn("nand:mixed-path-not-decisive", dec.evidence)
        self.assertFalse(dec.in_kit)

    def test_nand_with_registry_record_is_user_added(self):
        table = _table(("other.dll", 10, None))
        recs = [RegistryInstallRecord(
            app_name="Gamma App",
            hive_key="HKLM\\Software\\Apps\\Gamma App",
            install_path="\\NAND\\GammaApp\\gamma.exe")]
        dec = classify_file(_f("\\NAND\\GammaApp\\gamma.exe", 100, None),
                            table, recs)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)
        self.assertIn("registry:HKLM\\Software\\Apps\\Gamma App",
                      dec.evidence)


class TestPathsAndRegistry(unittest.TestCase):
    def test_program_files_absent_is_user_added(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(
            _f("\\Program Files\\Beta\\beta.exe", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)
        self.assertIn("path:user-area", dec.evidence)

    def test_storage_card_absent_is_user_added(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\Storage Card\\data.bin", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)

    def test_temp_absent_is_runtime_generated(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\Temp\\cache.tmp", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.RUNTIME_GENERATED)
        self.assertIn("path:runtime-area", dec.evidence)

    def test_registry_beats_runtime_area(self):
        table = _table(("other.dll", 10, None))
        recs = [RegistryInstallRecord(
            app_name="tempapp.exe",
            hive_key="HKLM\\Software\\Apps\\TempApp")]
        dec = classify_file(_f("\\Temp\\tempapp.exe", 100, None), table, recs)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)

    def test_windows_absent_is_unknown_path_never_proves_shipped(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\Windows\\dropped.dll", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)

    def test_timestamp_alone_never_decides(self):
        table = _table(("other.dll", 10, None))
        # Late timestamp, no other evidence: still UNKNOWN.
        dec = classify_file(_f("\\Windows\\dropped.dll", 100, None,
                               modified=LATER), table,
                            image_build_date=BUILD)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)
        self.assertTrue(any(e.startswith("timestamp:") for e in dec.evidence))

    def test_no_image_table_never_shipped(self):
        dec = classify_file(_f("\\Windows\\syslib.dll", 100, None), None)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)
        self.assertIn("fs-vs-image:no-image-table", dec.evidence)


class TestMapDocument(unittest.TestCase):
    def test_counts_and_excluded(self):
        sha = hashlib.sha256(b"s").hexdigest()
        table = _table(("syslib.dll", 100, sha),
                       ("romonly.dll", 50, None))
        files = [
            _f("\\NAND\\syslib.dll", 100, sha),          # SHIPPED
            _f("\\Program Files\\Beta\\beta.exe", 10),   # USER_ADDED
            _f("\\Temp\\cache.tmp", 10),                  # RUNTIME_GENERATED
            _f("\\NAND\\mystery.dat", 10),                # UNKNOWN
        ]
        modules = [Module(name="syslib.dll", path="\\NAND\\syslib.dll",
                          size=100, sha256=sha, exports=3, source="FAT32")]
        doc = build_provenance_map(
            files, modules, image_table=table,
            image_info={"kind": "synthetic-test", "sha256": "00", "size": 0})
        self.assertEqual(doc["counts"]["shipped"], 2)  # syslib + romonly
        self.assertEqual(doc["counts"]["user_added"], 1)
        self.assertEqual(doc["counts"]["runtime_generated"], 1)
        self.assertEqual(doc["counts"]["unknown"], 1)
        self.assertEqual(doc["counts"]["excluded"], 3)
        self.assertEqual(len(doc["excluded"]), 3)
        self.assertTrue(all("reason" in e for e in doc["excluded"]))
        self.assertEqual(doc["modules"][0]["class"], "SHIPPED")
        self.assertTrue(doc["modules"][0]["in_kit"])
        # JSON-serialisable.
        import json
        json.dumps(doc)


class TestContentData(unittest.TestCase):
    def test_zbf_verified_header_free_is_shipped_content(self):
        table = _table(("other.dll", 10, None))
        verified = frozenset({"\\book\\sample.zbf"})
        dec = classify_file(_f("\\BOOK\\sample.zbf", 100, None), table,
                            (), None, verified)
        self.assertEqual(dec.classification,
                         ProvenanceClass.SHIPPED_CONTENT)
        self.assertFalse(dec.in_kit)
        self.assertIn("content:ext-zbf", dec.evidence)
        self.assertIn("content:no-pe-header", dec.evidence)
        self.assertIn("content:in-factory-image", dec.evidence)
        self.assertIn("content:folder-BOOK", dec.evidence)

    def test_zbf_without_header_check_stays_unknown(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\BOOK\\sample.zbf", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)
        self.assertIn("content:ext-zbf-header-not-verified", dec.evidence)

    def test_zbf_not_in_verified_set_stays_unknown(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\BOOK\\sample.zbf", 100, None), table,
                            (), None, frozenset({"\\book\\other.zbf"}))
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)
        self.assertIn("content:ext-zbf-header-not-verified", dec.evidence)

    def test_zbf_under_user_area_is_user_added_not_content(self):
        table = _table(("other.dll", 10, None))
        verified = frozenset({"\\program files\\beta\\book.zbf"})
        dec = classify_file(
            _f("\\Program Files\\Beta\\book.zbf", 100, None), table,
            (), None, verified)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)
        self.assertIn("path:user-area", dec.evidence)

    def test_zbf_named_by_registry_record_is_user_added(self):
        table = _table(("other.dll", 10, None))
        recs = [RegistryInstallRecord(
            app_name="Gamma App",
            hive_key="HKLM\\Software\\Apps\\Gamma App",
            install_path="\\NAND\\GammaApp\\book.zbf")]
        verified = frozenset({"\\nand\\gammaapp\\book.zbf"})
        dec = classify_file(_f("\\NAND\\GammaApp\\book.zbf", 100, None),
                            table, recs, None, verified)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)

    def test_map_counts_shipped_content_and_excludes_it(self):
        table = _table(("other.dll", 10, None))
        verified = frozenset({"\\book\\a.zbf",
                              "\\data\\aozorabunko\\b.zbf"})
        files = [_f("\\BOOK\\a.zbf", 10),
                 _f("\\data\\AozoraBunko\\b.zbf", 10),
                 _f("\\NAND\\mystery.dat", 10)]
        doc = build_provenance_map(
            files, [], image_table=table,
            image_info={"kind": "synthetic-test"},
            verified_no_pe_header=verified)
        self.assertEqual(doc["counts"]["shipped_content"], 2)
        self.assertEqual(doc["counts"]["unknown"], 1)
        self.assertEqual(doc["counts"]["excluded"], 3)
        # Content rows stay in the excluded list, but with their
        # SHIPPED_CONTENT class — never UNKNOWN.
        by_path = {r["path"]: r for r in doc["excluded"]}
        self.assertEqual(by_path["\\BOOK\\a.zbf"]["class"],
                         "SHIPPED_CONTENT")
        self.assertIn("not code", by_path["\\BOOK\\a.zbf"]["reason"])
        self.assertEqual(by_path["\\NAND\\mystery.dat"]["class"],
                         "UNKNOWN")


class TestFlashFolders(unittest.TestCase):
    def test_platform_folder_absent_is_unknown_with_tag(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\Platform\\sys.dll", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.UNKNOWN)
        self.assertIn("flash-folder:platform-system", dec.evidence)

    def test_application_folder_absent_is_user_added(self):
        table = _table(("other.dll", 10, None))
        dec = classify_file(_f("\\Application\\Beta\\beta.exe", 100, None),
                            table)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)
        self.assertIn("flash-folder:application-customer", dec.evidence)

    def test_platform_folder_in_table_is_shipped(self):
        table = _table(("sys.dll", 100, None))
        dec = classify_file(_f("\\Platform\\sys.dll", 100, None), table)
        self.assertEqual(dec.classification, ProvenanceClass.SHIPPED)


class TestRegistryExtraction(unittest.TestCase):
    def _keys(self):
        return [
            RegistryKey(path="HKLM\\Software\\Apps", subkeys=[
                RegistryKey(
                    path="HKLM\\Software\\Apps\\Gamma App",
                    values=[
                        RegistryValue(name="InstallDir",
                                      value="\\NAND\\GammaApp",
                                      type_name="REG_SZ"),
                        RegistryValue(name="CAB", value="gamma.cab",
                                      type_name="REG_SZ")]),
                RegistryKey(
                    path="HKLM\\Software\\Apps\\Delta",
                    values=[RegistryValue(name="InstallDir",
                                          value="\\Program Files\\Delta",
                                          type_name="REG_SZ")]),
            ]),
            RegistryKey(
                path="HKLM\\Software\\Microsoft\\Windows\\"
                     "CurrentVersion\\Uninstall",
                subkeys=[
                    RegistryKey(
                        path="HKLM\\Software\\Microsoft\\Windows\\"
                             "CurrentVersion\\Uninstall\\Epsilon",
                        values=[RegistryValue(name="InstallLocation",
                                              value="\\Storage Card\\Epsilon",
                                              type_name="REG_SZ")]),
                ]),
            RegistryKey(path="HKLM\\Software\\Other",
                        values=[RegistryValue(name="X", value="y",
                                              type_name="REG_SZ")]),
        ]

    def test_apps_subkeys_uninstall_and_cab(self):
        recs = records_from_registry(self._keys())
        by_name = {r.app_name: r for r in recs}
        self.assertEqual(set(by_name), {"Gamma App", "Delta", "Epsilon"})
        self.assertEqual(by_name["Gamma App"].kind, "cab")
        self.assertEqual(by_name["Gamma App"].install_path,
                         "\\NAND\\GammaApp")
        self.assertEqual(by_name["Delta"].kind, "apps")
        self.assertEqual(by_name["Epsilon"].kind, "uninstall")
        self.assertEqual(by_name["Epsilon"].install_path,
                         "\\Storage Card\\Epsilon")
        # The Apps key itself and unrelated keys produce no records.
        self.assertNotIn("Apps", by_name)
        self.assertNotIn("Other", by_name)

    def test_no_keys_no_records(self):
        self.assertEqual(records_from_registry([]), [])

    def test_cab_record_classifies_user_added_with_tag(self):
        table = _table(("other.dll", 10, None))
        recs = [RegistryInstallRecord(
            app_name="Gamma App",
            hive_key="HKLM\\Software\\Apps\\Gamma App",
            install_path="\\NAND\\GammaApp\\gamma.exe", kind="cab")]
        dec = classify_file(_f("\\NAND\\GammaApp\\gamma.exe", 100, None),
                            table, recs)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)
        self.assertIn("registry:cab-install", dec.evidence)

    def test_uninstall_record_classifies_user_added_with_tag(self):
        table = _table(("other.dll", 10, None))
        recs = [RegistryInstallRecord(
            app_name="Epsilon",
            hive_key="HKLM\\Software\\Microsoft\\Windows\\"
                     "CurrentVersion\\Uninstall\\Epsilon",
            install_path="\\Storage Card\\Epsilon", kind="uninstall")]
        dec = classify_file(
            _f("\\Storage Card\\Epsilon\\eps.exe", 100, None), table, recs)
        self.assertEqual(dec.classification, ProvenanceClass.USER_ADDED)
        self.assertIn("registry:uninstall-entry", dec.evidence)


class TestChecksSection(unittest.TestCase):
    def test_dormant_registry_and_active_content_checks(self):
        table = _table(("other.dll", 10, None))
        verified = frozenset({"\\book\\a.zbf"})
        doc = build_provenance_map(
            [_f("\\BOOK\\a.zbf", 10),
             _f("\\Platform\\sys.dll", 10)],
            [Module(name="sys.dll", path="\\Windows\\sys.dll", size=10,
                    exports=1, source="rom-toc")],
            image_table=table,
            image_info={"kind": "synthetic-test"},
            verified_no_pe_header=verified,
            registry_status={"status": "dormant", "hives_found": 0,
                             "keys": 0, "values": 0,
                             "detail": "no hives found"})
        checks = doc["checks"]
        self.assertEqual(checks["registry"]["status"], "dormant")
        self.assertEqual(checks["registry"]["records"], 0)
        self.assertEqual(checks["flash_folders"]["status"], "active")
        self.assertEqual(checks["flash_folders"]["platform_files"], 1)
        self.assertEqual(checks["flash_folders"]["application_files"], 0)
        self.assertEqual(checks["content_data"]["status"], "active")
        self.assertEqual(checks["content_data"]["verified_no_pe_header"], 1)
        self.assertEqual(checks["content_data"]["shipped_content"], 1)
        self.assertIn("shipped_content", doc["counts"])
        # ROM-image modules carry the base-os add-on attribute.
        self.assertEqual(doc["modules"][0]["add_on"], "base-os")

    def test_no_registry_status_is_not_run(self):
        doc = build_provenance_map([], [], image_table=None)
        self.assertEqual(doc["checks"]["registry"]["status"], "not-run")
        self.assertEqual(doc["checks"]["content_data"]["status"],
                         "dormant")


if __name__ == "__main__":
    unittest.main()
