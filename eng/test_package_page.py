"""Check what a consumer receives in the package archive."""
from io import BytesIO
from pathlib import Path
import runpy
import unittest
import xml.etree.ElementTree as ET
from zipfile import ZipFile

CHECK = runpy.run_path(str(Path(__file__).with_name("check-package-consumer.py")))
PACKAGE = "Incursa.OpenAI.Guardrails"
ROOT = CHECK["ROOT"]
URL = CHECK["PROJECT_URL"]


class PackagePageTests(unittest.TestCase):
    def setUp(self):
        self.metadata = ET.fromstring(f"""
            <metadata>
              <projectUrl>{URL}</projectUrl>
              <repository type="git" url="{URL}" />
              <tags>openai guardrails safety moderation pii llm ai dotnet incursa</tags>
              <icon>icon.png</icon>
              <readme>README.md</readme>
            </metadata>""")
        self.files = {
            "LICENSE": b"license",
            "NOTICE.md": b"notice",
            "README.md": (ROOT / "README.md").read_bytes(),
            "icon.png": (ROOT / "NuGet/icon.png").read_bytes(),
        }

    def check(self):
        with ZipFile(BytesIO(), "w") as package:
            for name, content in self.files.items():
                package.writestr(name, content)
            CHECK["check_package_page"](package, self.metadata, PACKAGE)

    def test_valid_archive(self):
        self.check()

    def test_missing_incorrect_or_undeclared_icon(self):
        original = self.files.pop("icon.png")
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()
        self.files["icon.png"] = b"placeholder"
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()
        self.files["icon.png"] = original
        self.metadata.remove(self.metadata.find("icon"))
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()

    def test_legacy_icon_is_not_packed_alongside_the_current_icon(self):
        self.files["package-icon.png"] = b"old"
        with self.assertRaisesRegex(ValueError, "icon"):
            self.check()

    def test_wrong_project(self):
        self.metadata.find("projectUrl").text = "https://example.com"
        with self.assertRaisesRegex(ValueError, "public project"):
            self.check()

    def test_missing_tags(self):
        self.metadata.find("tags").text = "openai"
        with self.assertRaisesRegex(ValueError, "tags"):
            self.check()

    def test_wrong_readme(self):
        self.files["README.md"] = b"# Other.Package"
        with self.assertRaisesRegex(ValueError, "identify"):
            self.check()

    def test_broken_links(self):
        original = self.files["README.md"]
        for link in ("", "../README.md", "../../docs/design.md", URL + "/blob/main/missing.md"):
            with self.subTest(link=link), self.assertRaisesRegex(ValueError, "link"):
                self.files["README.md"] = original + f"\n[Example]({link})".encode()
                self.check()
