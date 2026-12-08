"""Independent CycloneDX schema checks for both candidate inventories."""
import sys
import tarfile
from cyclonedx.schema import SchemaVersion
from cyclonedx.validation.json import JsonStrictValidator

with tarfile.open(sys.argv[1], "r:gz") as tar:
    for name in ("SBOM.cdx.json", "CBOM.cdx.json"):
        entries = [m for m in tar if m.name.endswith("/" + name)]
        if len(entries) != 1 or not entries[0].isfile() or entries[0].size > 4 * 1024 * 1024:
            raise ValueError("invalid inventory member: " + name)
        data = tar.extractfile(entries[0]).read().decode("utf-8")
        errors = JsonStrictValidator(SchemaVersion.V1_6).validate_str(data)
        if errors is not None:
            raise ValueError(str(errors))
        print("PASS: CycloneDX 1.6 strict JSON schema: " + name)
