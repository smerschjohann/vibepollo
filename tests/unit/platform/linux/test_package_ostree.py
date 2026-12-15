#!/usr/bin/env python3
"""Verify OSTree / rpm-ostree deployment detection and scriptlet guards."""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[4]
BRAND = sys.argv[2] if len(sys.argv) > 2 else "vibepollo"
assert BRAND in ("vibepollo", "vibeshine")


def rpm_section(spec_text: str, section: str, following: str) -> str:
    body = spec_text.split(f"\n%{section}\n", 1)[1].split(f"\n%{following}\n", 1)[0]
    return body.replace("%%", "%")


def extract_function(source: str, name: str) -> str:
    match = re.search(r"^" + re.escape(name) + r"\(\) \{\n.*?^\}$", source, re.M | re.S)
    assert match, f"missing {name}()"
    return match.group()


def rewrite_ostree_markers(script: str, root: pathlib.Path, systemd_dir: pathlib.Path) -> str:
    replacements = {
        "/run/ostree-booted": str(root / "run/ostree-booted"),
        "/sysroot/ostree": str(root / "sysroot/ostree"),
        "/usr/lib/ostree-boot": str(root / "usr/lib/ostree-boot"),
        "/ostree": str(root / "ostree"),
        "/run/systemd/system": str(systemd_dir),
    }
    pattern = re.compile("|".join(re.escape(k) for k in replacements))
    return pattern.sub(lambda m: replacements[m.group(0)], script)


def build_ostree_harness(source: str, fn_name: str, marker_root: pathlib.Path, systemd_dir: pathlib.Path, bin_dir: pathlib.Path) -> str:
    fn = rewrite_ostree_markers(extract_function(source, fn_name), marker_root, systemd_dir)
    return f"export PATH={str(bin_dir)}:/usr/bin:/bin\n{fn}\n{fn_name}\n"


def test_detection_matrix(contexts):
    shells = ["sh", "bash"] + ([shutil.which("dash")] if shutil.which("dash") else [])
    count = 0
    for label, source, fn_name in contexts:
        for shell in shells:
            with tempfile.TemporaryDirectory(prefix="ostree-detect-") as tmp:
                base = pathlib.Path(tmp)
                marker_root = base / "root"
                systemd_dir = marker_root / "run/systemd/system"
                bin_dir = base / "bin"
                systemd_dir.mkdir(parents=True)
                bin_dir.mkdir()

                # 1. Traditional host with systemd running -> NOT ostree, even if rpm-ostree CLI exists.
                rpm_ostree_bin = bin_dir / "rpm-ostree"
                rpm_ostree_bin.write_text("#!/bin/sh\nexit 0\n")
                rpm_ostree_bin.chmod(0o755)
                res = subprocess.run(
                    [shell, "-c", build_ostree_harness(source, fn_name, marker_root, systemd_dir, bin_dir)],
                    capture_output=True, text=True, check=False,
                )
                assert res.returncode != 0, (label, shell, "systemd+rpm-ostree cli must not trigger ostree")
                count += 1

                # 2. Traditional non-systemd chroot without rpm-ostree or ostree markers -> NOT ostree.
                shutil.rmtree(systemd_dir)
                rpm_ostree_bin.unlink()
                res = subprocess.run(
                    [shell, "-c", build_ostree_harness(source, fn_name, marker_root, systemd_dir, bin_dir)],
                    capture_output=True, text=True, check=False,
                )
                assert res.returncode != 0, (label, shell, "non-ostree chroot must not trigger ostree")
                count += 1

                # 3. rpm-ostree bwrap sandbox: no /run/systemd/system + rpm-ostree binary present -> ostree.
                rpm_ostree_bin.write_text("#!/bin/sh\nexit 0\n")
                rpm_ostree_bin.chmod(0o755)
                res = subprocess.run(
                    [shell, "-c", build_ostree_harness(source, fn_name, marker_root, systemd_dir, bin_dir)],
                    capture_output=True, text=True, check=False,
                )
                assert res.returncode == 0, (label, shell, "bwrap without systemd + rpm-ostree must trigger ostree")
                count += 1

                # 4. Individual filesystem markers (e.g. bootc/ostree without rpm-ostree CLI in PATH).
                rpm_ostree_bin.unlink()
                for rel in ("usr/lib/ostree-boot", "sysroot/ostree", "ostree", "run/ostree-booted"):
                    target = marker_root / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if rel == "run/ostree-booted":
                        target.write_text("")
                    else:
                        target.mkdir()
                    res = subprocess.run(
                        [shell, "-c", build_ostree_harness(source, fn_name, marker_root, systemd_dir, bin_dir)],
                        capture_output=True, text=True, check=False,
                    )
                    assert res.returncode == 0, (label, shell, rel, "marker must trigger ostree")
                    if target.is_dir():
                        target.rmdir()
                    else:
                        target.unlink()
                    count += 1
    return count


def test_scriptlet_execution_in_bwrap_hardlink_env(contexts):
    """Run actual scriptlets from top to exit 0 under a simulated rpm-ostree bwrap tree."""
    shells = ["sh", "bash"] + ([shutil.which("dash")] if shutil.which("dash") else [])
    count = 0
    for label, source, fn_name in contexts:
        arg = "0" if label in ("RPM preun", "RPM postun") else "remove" if label in ("prerm", "postrm") else "1"
        for shell in shells:
            with tempfile.TemporaryDirectory(prefix="ostree-scriptlet-") as tmp:
                base = pathlib.Path(tmp)
                marker_root = base / "root"
                systemd_dir = marker_root / "run/systemd/system"
                libexec = base / "usr/libexec/vibeshine"
                libexec.mkdir(parents=True)
                controller = libexec / f"{BRAND}-session-controller"
                controller.write_text("#!/bin/sh\nexit 99\n")
                controller.chmod(0o755)
                # Reproduce OSTree object-store hardlinks (%h >= 2) that broke prein.
                os.link(controller, libexec / f"{BRAND}-session-controller.ostree-obj")
                assert controller.stat().st_nlink == 2

                bin_dir = base / "bin"
                bin_dir.mkdir()
                rpm_ostree_bin = bin_dir / "rpm-ostree"
                rpm_ostree_bin.write_text("#!/bin/sh\nexit 0\n")
                rpm_ostree_bin.chmod(0o755)
                (marker_root / "usr/lib/ostree-boot").mkdir(parents=True)

                # Guard against any forbidden live-host action inside bwrap.
                for forbidden in ("systemctl", "modprobe", "udevadm", "setcap", "chown", "chmod", "systemd-sysusers"):
                    stub = bin_dir / forbidden
                    stub.write_text(f"#!/bin/sh\necho FORBIDDEN:{forbidden} >&2\nexit 97\n")
                    stub.chmod(0o755)

                script = (
                    source
                    .replace(f"@VIBESHINE_PRIVILEGED_LIBEXEC_INSTALL_DIR@", str(libexec))
                    .replace("%{_prefix}/libexec/vibeshine", str(libexec))
                    .replace("@CMAKE_INSTALL_FULL_BINDIR@", str(base / "usr/bin"))
                    .replace("%{_bindir}", str(base / "usr/bin"))
                    .replace("@VIBESHINE_SYSUSERS_INSTALL_DIR@", str(base / "usr/lib/sysusers.d"))
                    .replace("@VIBESHINE_BASE_POSTINST@", "echo FORBIDDEN:base-postinst >&2; exit 97")
                )
                script = rewrite_ostree_markers(script, marker_root, systemd_dir)
                script = (
                    script
                    .replace("if ! vibepollo_quiesce_or_abort; then", "if ! (echo FORBIDDEN:quiesce >&2; exit 97); then")
                    .replace("if ! vibepollo_remove_or_abort; then", "if ! (echo FORBIDDEN:remove >&2; exit 97); then")
                    .replace("vibepollo_remove_or_abort || {", "(echo FORBIDDEN:remove >&2; exit 97) || {")
                    .replace("vibepollo_finish_removal || {", "(echo FORBIDDEN:finish_removal >&2; exit 97) || {")
                )
                script = f'export PATH="{bin_dir}:/usr/bin:/bin"\n' + script
                res = subprocess.run(
                    [shell, "-s", arg],
                    input=script,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                assert res.returncode == 0, (label, shell, res.returncode, res.stdout, res.stderr)
                assert "FORBIDDEN:" not in res.stderr, (label, shell, res.stderr)
                if label in ("postinst", "RPM post"):
                    assert "sudo vibepollo migrate" in res.stdout, (label, res.stdout)
                    assert "vibepollo-session-controller.service" in res.stdout, (label, res.stdout)
                count += 1
    return count


def main():
    linux = ROOT / "packaging/linux"
    spec = (linux / "copr/Sunshine.spec").read_text()
    contexts = [
        ("preinst", (linux / "vibeshine-preinst.in").read_text(), f"{BRAND}_is_ostree_deployment"),
        ("postinst", (linux / f"{BRAND}-postinst.in").read_text(), f"{BRAND}_is_ostree_deployment"),
        ("prerm", (linux / f"{BRAND}-prerm.in").read_text(), f"{BRAND}_is_ostree_deployment"),
        ("postrm", (linux / "vibeshine-postrm.in").read_text(), f"{BRAND}_is_ostree_deployment"),
        ("RPM pre", rpm_section(spec, "pre", "post"), f"{BRAND}_is_ostree_deployment"),
        ("RPM post", rpm_section(spec, "post", "preun"), f"{BRAND}_is_ostree_deployment"),
        ("RPM preun", rpm_section(spec, "preun", "postun"), f"{BRAND}_preun_is_ostree_deployment"),
        ("RPM postun", rpm_section(spec, "postun", "files"), f"{BRAND}_is_ostree_deployment"),
    ]
    detect_count = test_detection_matrix(contexts)
    exec_count = test_scriptlet_execution_in_bwrap_hardlink_env(contexts)

    # Ensure RPM payloads encode required capabilities/ownership directly.
    assert "%attr(0700,root,root) %caps(cap_kill,cap_setgid,cap_setuid+p) %{_prefix}/libexec/vibeshine/vibepollo-session-broker" in spec
    assert "%attr(0750,root,vibepollo) %caps(cap_sys_admin,cap_sys_nice+p) %{_prefix}/libexec/vibeshine/vibepollo-host" in spec
    print(f"{BRAND}: {detect_count} OSTree detection cases and {exec_count} bwrap-hardlink scriptlet cases passed.")


if __name__ == "__main__":
    main()
