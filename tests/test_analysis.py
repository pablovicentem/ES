import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
JSC = Path("/System/Library/Frameworks/JavaScriptCore.framework/Versions/A/Helpers/jsc")
NODE = shutil.which("node")


class AnalysisTest(unittest.TestCase):
    @unittest.skipUnless(NODE or JSC.exists(), "Node.js o JavaScriptCore no están disponibles")
    def test_cross_server_correlation_and_services(self):
        files = ["app/js/spec.js", "app/js/parser.js", "app/js/analyzer.js", "tests/test_analysis.js"]
        if NODE:
            script = "const fs=require('fs'),vm=require('vm');for(const f of process.argv.slice(1))vm.runInThisContext(fs.readFileSync(f,'utf8'),{filename:f})"
            command = [NODE, "-e", script, *files]
        else:
            command = [str(JSC), *files]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr or result.stdout)
