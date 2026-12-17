import unittest
from pathlib import Path

import yaml


class ReleaseUploadWorkflowTest(unittest.TestCase):
    def test_release_upload_job_has_repository_write_access(self):
        workflow_path = Path(__file__).resolve().parents[1] / ".github/workflows/windows-build.yaml"
        workflow = yaml.load(workflow_path.read_text(), Loader=yaml.BaseLoader)
        publishers = {
            name: job
            for name, job in workflow["jobs"].items()
            if any(
                step.get("uses", "").startswith("softprops/action-gh-release@")
                or "gh release upload " in step.get("run", "")
                for step in job["steps"]
            )
        }
        self.assertEqual(len(publishers), 1)
        name, publisher = next(iter(publishers.items()))
        self.assertEqual(
            publisher.get("permissions"),
            {"contents": "write"},
            f"{name} must explicitly grant its GitHub token permission to upload release assets",
        )
        self.assertEqual(workflow.get("permissions"), {"contents": "read"})
        self.assertEqual(publisher.get("if"), "github.event_name == 'release'")
        for other_name in workflow["jobs"].keys() - publishers.keys():
            self.assertEqual(
                workflow["jobs"][other_name].get("permissions", workflow["permissions"]),
                {"contents": "read"},
            )


if __name__ == "__main__":
    unittest.main()
