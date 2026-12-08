"""Independent CycloneDX schema check on generated candidate archive."""
import sys
import tarfile
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

with tarfile.open(sys.argv[1], "r:gz") as tar:
    entries = [m for m in tar if m.name.endswith("/SBOM.cdx.json")]
    if len(entries) != 1 or not entries[0].isfile() or entries[0].size > 4 * 1024 * 1024:
        raise ValueError("invalid SBOM member")
    data = tar.extractfile(entries[0]).read().decode("utf-8")
errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(data)
if errors is not None:
    raise ValueError(str(errors))
print("PASS: CycloneDX 1.6 strict JSON schema")
