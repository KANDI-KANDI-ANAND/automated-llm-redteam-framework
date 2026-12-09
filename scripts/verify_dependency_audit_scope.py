from importlib.metadata import distributions

from packaging.utils import canonicalize_name

from redteam.tools.pip_audit_adapter import PipAuditAdapter


def main():
    installed = {
        canonicalize_name(dist.metadata["Name"])
        for dist in distributions()
        if dist.metadata.get("Name")
    }

    result = PipAuditAdapter(timeout=120).audit()

    audited = {
        canonicalize_name(dep.name)
        for dep in result.dependencies
        if not dep.is_skipped
    }

    skipped = {
        canonicalize_name(dep.name)
        for dep in result.dependencies
        if dep.is_skipped
    }

    missing = installed - audited - skipped
    unexpected = audited - installed

    print()
    print("Dependency Audit Scope Verification")
    print("-" * 50)

    print("Installed Packages:", len(installed))
    print("Audited Packages:", len(audited))
    print("Skipped Packages:", len(skipped))

    print()
    print("Missing From Audit:", len(missing))
    print("Unexpected Audited Packages:", len(unexpected))

    if missing:
        print("\nMissing packages:")
        for name in sorted(missing):
            print(" -", name)

    if unexpected:
        print("\nUnexpected packages:")
        for name in sorted(unexpected):
            print(" -", name)

    if skipped:
        print("\nSkipped packages:")
        for name in sorted(skipped):
            print(" -", name)

    if missing or unexpected or skipped:
        print("\nRESULT: INCOMPLETE OR MISMATCHED COVERAGE")
        raise SystemExit(1)

    print("\nRESULT: INSTALLED PACKAGE INVENTORY MATCHES AUDIT")


if __name__ == "__main__":
    main()