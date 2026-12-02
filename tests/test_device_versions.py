import tempfile
import unittest
from pathlib import Path

from rayneo.device_info import extract_device_info
from rayneo.log_scan import read_versions


class DeviceVersionTests(unittest.TestCase):
    def import_versions(self, filename, text):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / filename
            path.write_text(text, encoding="utf-8")
            return read_versions([str(path)])

    def test_android_release_build_model_and_sdk_are_read_on_import(self):
        info = self.import_versions(
            "native_android_2026_11_27.log",
            "[INFO][2026-11-27 17:06:10.950][pid=17] [PackageInfo] "
            '{"versionName":"0.3.0","versionCode":526}\n'
            '[INFO][2026-11-27 17:06:10.951][pid=17] "Build.MODEL":"Pixel 9 Pro", '
            "Build.VERSION.RELEASE=16\n"
            "2026-11-27 17:06:11.000 RayneoNet-v1.1.54-ci.main.15998.28843+qa | Info\n",
        )
        self.assertEqual(info["手机平台"], "Android")
        self.assertEqual(info["手机型号"], "Pixel 9 Pro")
        self.assertEqual(info["手机系统版本"], "16")
        self.assertEqual(info["App版本"], "0.3.0+526")
        self.assertEqual(info["RayneoNet SDK"], "v1.1.54-ci.main.15998.28843+qa")

    def test_ios_bundle_version_and_hardware_identifier(self):
        info = self.import_versions(
            "native_ios_2026_11_27.log",
            '{"CFBundleShortVersionString":"1.0.35","CFBundleVersion":"526",'
            '"modelCode":"iPhone18,2","iosVersion":"27.0.1"}\n',
        )
        self.assertEqual(info["手机平台"], "iOS")
        self.assertEqual(info["手机型号"], "iPhone 17 Pro Max (iPhone18,2)")
        self.assertEqual(info["手机系统版本"], "27.0.1")
        self.assertEqual(info["App版本"], "1.0.35+526")

    def test_ai_model_names_do_not_override_phone_model(self):
        info = self.import_versions(
            "native_android_2026_11_27.log",
            '2026-11-27 17:06:11 [AndroidDeviceInfo] {"model":"V2509A"}\n'
            + (
                '2026-11-27 19:16:10 [Inference] {"modelName":"QWEN3_7_MAX",'
                '"deviceModel":"QWEN3_7_MAX","modelCode":"QWEN3_7_MAX"}\n'
            )
            * 100,
        )
        self.assertEqual(info["手机型号"], "V2509A")

    def test_no_phone_model_is_guessed_from_model_names_or_message_contents(self):
        info = self.import_versions(
            "native_android_2026_11_27.log",
            "2026-11-27 17:06:11 androidVersion=16, appVersion=0.3.0\n"
            "2026-11-27 19:16:10 [AI] modelName=QWEN3_7_MAX modelCode=QWEN3_7_MAX\n"
            '2026-11-27 19:16:11 [Message] "iPhone18,2" device_model=QWEN3_7_MAX\n',
        )
        self.assertNotIn("手机型号", info)
        self.assertEqual(info["App版本"], "0.3.0")

    def test_full_versions_preserve_dotted_builds_prerelease_and_metadata(self):
        for key_value, expected in (
            ('appVersion=1.0.8, appVersionBuild="01.00.08.0235"', "1.0.8.235"),
            (
                '"app_full_version":"0.3.0-rc.01+20261127.001"',
                "0.3.0-rc.01+20261127.001",
            ),
            ('"app_version":"0.3.0","build_version":"526"', "0.3.0+526"),
            ("appVersionName=0.3.0 (526)", "0.3.0+526"),
            ("appVersion=0.3.0", "0.3.0"),
        ):
            with self.subTest(record=key_value):
                info = extract_device_info(
                    {
                        "native_ios.log": "İ 2026-11-27 17:06:11 [App] " + key_value,
                        "versions.rev": "small_core Strix OS 2.0.0.184-rc.1+qa",
                    }
                )
                self.assertEqual(info["App版本"], expected)
                self.assertEqual(info["眼镜系统版本"], "Strix OS 2.0.0.184-rc.1+qa")

    def test_repeated_short_version_does_not_displace_app_start_build(self):
        info = self.import_versions(
            "2026-11-27-17.log",
            "2026-11-27 17:00:00 [pid=17] [App] appVersion=0.3.0+526\n"
            + "".join(
                f"2026-11-27 17:10:{second:02d} [pid=17] appVersion=0.3.0\n"
                for second in range(60)
            ),
        )
        self.assertEqual(info["App版本"], "0.3.0+526")

    def test_short_version_is_never_combined_with_another_session_or_package(self):
        for current in ("0.4.0", "0.3.0"):
            with self.subTest(current=current):
                info = self.import_versions(
                    "native_android_2026_11_27.log",
                    "2026-11-27 17:00:00 [pid=17] appVersion=0.3.0+526\n"
                    f"2026-11-27 17:10:00 [pid=18] appVersion={current}\n"
                    "2026-11-27 17:10:01 [pid=18] buildNumber=100\n"
                    "2026-11-27 17:10:02 [OtherSDK] versionName=9.9.9 versionCode=99\n",
                )
                self.assertEqual(info["App版本"], current)
