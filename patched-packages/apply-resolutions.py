#!/usr/bin/env python3
"""Add the pinned JavaScript versions in resolutions.json to a package.json."""
import json
import sys
from pathlib import Path

package = Path(sys.argv[1])
data = json.loads(package.read_text(encoding="utf-8"))
data.setdefault("resolutions", {}).update(json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")))
package.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
