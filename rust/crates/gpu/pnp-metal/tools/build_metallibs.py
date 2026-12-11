#!/usr/bin/env python3
"""Build, check or reproduce a bounded, fingerprinted app-bundle profile set (Xcode's Metal compiler).

Build:      python3 build_metallibs.py --sdk iphoneos --output App/MetalProfiles
Check:      python3 build_metallibs.py --check App/MetalProfiles
Reproduce:  python3 build_metallibs.py --verify App/MetalProfiles

A build writes one .pnpmetallib per MSM profile (window x scan size) and ntt.pnpmetallib,
each prefixed with PNPMTL01 and the SHA-256 of the exact source it was compiled from (the
runtime refuses a library whose fingerprint is not its own source's and compiles the source
instead), and SOURCES.sha256 beside them: per library the source's fingerprint and the
SHA-256 of the library's own bytes, after a header naming the Metal compiler, the Xcode and
the target. The same sources and the same Xcode give the same bytes.

--check needs no Metal compiler: it recomputes every fingerprint from the shader sources in
this crate and hashes every library, and fails when a library, its fingerprint or its bytes
no longer match SOURCES.sha256, or when the two disagree on the set of libraries.
--verify rebuilds the set with this machine's Metal compiler into a temporary directory and
compares it byte for byte with the directory's; it refuses to compare when the compiler is
not the one SOURCES.sha256 records (the bytes depend on it), and says which to use.

Add the output files to the application's Copy Bundle Resources phase and call
shader_cache::set_library_directory(bundle_directory) (pnp_set_metal_library_dir in C)
before creating a backend.
"""
import argparse
import hashlib
import pathlib
import plistlib
import os
import re
import subprocess
import sys
import tempfile

SHADERS = pathlib.Path(__file__).resolve().parents[1] / 'src' / 'shaders'
MAGIC = b'PNPMTL01'
PROFILE = re.compile(r'w(\d+)-s1-scan(\d+)\.pnpmetallib')


def msm_source(window, scan):
    fp, curve, msm = [(SHADERS / f'{name}.metal').read_text() for name in ['fp', 'curve', 'msm']]
    return '\n'.join([fp, curve, msm.replace('#define MSM_WBITS 4', f'#define MSM_WBITS {window}')
                      .replace('#define MSM_SIGNED 0', '#define MSM_SIGNED 1')
                      .replace('#define SCAN_LOCAL 512u', f'#define SCAN_LOCAL {scan}u')])


def ntt_source():
    return '\n'.join((SHADERS / f'{name}.metal').read_text() for name in ['fr', 'ntt'])


def source_for(name):
    """The source a library of this file name is compiled from, or None for an unknown name."""
    m = PROFILE.fullmatch(name)
    if m:
        return msm_source(int(m[1]), int(m[2]))
    return ntt_source() if name == 'ntt.pnpmetallib' else None


def fingerprint(source):
    return hashlib.sha256(source.encode()).digest()


def read_manifest(directory):
    """(compiler line, {name: (fingerprint, bytes sha256)}) of SOURCES.sha256, or (None, {})."""
    manifest = directory / 'SOURCES.sha256'
    if not manifest.exists():
        return None, {}
    compiler, recorded = None, {}
    for line in manifest.read_text().splitlines():
        if line.startswith('# compiler: '):
            compiler = line[len('# compiler: '):].strip()
        elif line.strip() and not line.startswith('#'):
            fields = line.split()
            recorded[fields[-1]] = (fields[0], fields[1] if len(fields) == 3 else None)
    return compiler, recorded


def check(directory):
    failures = []
    libraries = sorted(p.name for p in directory.glob('*.pnpmetallib'))
    manifest = directory / 'SOURCES.sha256'
    compiler, recorded = read_manifest(directory)
    if not manifest.exists():
        failures.append(f'{manifest} is missing')
    elif compiler is None:
        failures.append(f'{manifest} does not name the compiler (# compiler: ...)')
    if not libraries:
        failures.append(f'no .pnpmetallib in {directory}')
    for name in sorted(set(libraries) | set(recorded)):
        source = source_for(name)
        if source is None:
            failures.append(f'{name}: not a library this tool builds')
            continue
        if name not in libraries:
            failures.append(f'{name}: listed in SOURCES.sha256, but there is no such library')
            continue
        want = fingerprint(source)
        data = (directory / name).read_bytes()
        stale = []
        if data[:8] != MAGIC or data[8:40] != want:
            stale.append(f'{name}: compiled from other shader sources than {SHADERS.name}/ holds now')
        fingerprint_recorded, bytes_recorded = recorded.get(name, (None, None))
        if fingerprint_recorded != want.hex():
            stale.append(f'{name}: SOURCES.sha256 does not record the current sources')
        if bytes_recorded != hashlib.sha256(data).hexdigest():
            stale.append(f'{name}: its bytes are not the ones SOURCES.sha256 records')
        failures += stale
        print(f'{name:28s} {len(data):>8d} B  {"STALE" if stale else "fresh"}  {want.hex()[:16]}')
    if failures:
        print('the Metal libraries do not match SOURCES.sha256 or the shader sources:', *failures, sep='\n    ', file=sys.stderr)
        print('rebuild them: scripts/build-xcframework.sh --metallibs (or this tool with --sdk and --output)',
              file=sys.stderr)
        return 1
    print(f'{len(libraries)} Metal libraries match the shader sources and SOURCES.sha256 ({compiler})')
    return 0


def verify(directory, sdk):
    """Rebuild into a temporary directory with this machine's compiler and compare bytes."""
    compiler, recorded = read_manifest(directory)
    if not recorded:
        print(f'{directory}/SOURCES.sha256 is missing or empty', file=sys.stderr)
        return 1
    tool, metal_env, here = metal_tool(sdk)
    if here != compiler:
        print(f'the libraries were built with\n    {compiler}\nthis machine has\n    {here}\nTheir bytes depend on '
              'the Metal compiler, the Xcode and the MetalToolchain component, so they can only be reproduced '
              'with those: select the Xcode (xcode-select, DEVELOPER_DIR) and install the MetalToolchain build '
              'named above (xcodebuild -downloadComponent MetalToolchain), or rebuild the libraries here '
              '(scripts/build-xcframework.sh --metallibs) and commit the result.', file=sys.stderr)
        return 1
    windows = sorted({int(PROFILE.fullmatch(n)[1]) for n in recorded if PROFILE.fullmatch(n)})
    scans = sorted({int(PROFILE.fullmatch(n)[2]) for n in recorded if PROFILE.fullmatch(n)})
    with tempfile.TemporaryDirectory(prefix='pnp-metallib-verify-') as out:
        out = pathlib.Path(out)
        build(tool, metal_env, sdk, None, windows, scans, out, compiler)
        different = [n for n in sorted(recorded) if (out / n).read_bytes() != (directory / n).read_bytes()]
    if different:
        print('rebuilt with the recorded compiler, these differ from the committed bytes:', *different,
              sep='\n    ', file=sys.stderr)
        return 1
    print(f'{len(recorded)} Metal libraries rebuilt with {compiler} are byte-identical to {directory}')
    return 0


def metal_tool(sdk):
    """(xcrun command, environment, compiler identity) for the SDK's Metal compiler."""
    metal_env = dict(os.environ)
    if subprocess.run(['xcrun', '--find', 'metal'], env=metal_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode != 0:
        for candidate in pathlib.Path('/Applications').glob('Xcode*.app'):
            developer = candidate / 'Contents' / 'Developer'
            if (developer / 'Toolchains' / 'XcodeDefault.xctoolchain' / 'usr' / 'bin' / 'metal').exists():
                metal_env['DEVELOPER_DIR'] = str(developer)
                break
    tool = ['xcrun', '-sdk', sdk]
    probe = subprocess.run(tool + ['metal', '--version'], env=metal_env, capture_output=True)
    if probe.returncode:
        # New Xcode installs Metal as an Apple cryptex. The SDK's proxy can fail
        # to resolve it even after a successful official component download.
        # Use xcrun's supported toolchain selection, never invoke a guessed bin.
        installed = sorted(pathlib.Path('/var/run/com.apple.security.cryptexd/mnt').glob(
            'com.apple.MobileAsset.MetalToolchain-*/Metal.xctoolchain/ToolchainInfo.plist'), reverse=True)
        for info in installed[:4]:
            identifier = plistlib.loads(info.read_bytes()).get('Identifier', '')
            if not identifier.startswith('com.apple.dt.toolchain.Metal.'):
                continue
            candidate = ['xcrun', '--toolchain', identifier, '-sdk', sdk]
            probe = subprocess.run(candidate + ['metal', '--version'], env=metal_env, capture_output=True)
            if probe.returncode == 0:
                tool = candidate
                break
        else:
            raise RuntimeError(probe.stderr.decode(errors='replace'))
    metal = (probe.stdout.decode(errors='replace').splitlines() or ['metal'])[0].strip()
    xcode = subprocess.run(['xcodebuild', '-version'], env=metal_env, capture_output=True, text=True).stdout.split()
    xcode = ' '.join(xcode[:2]) + (f' ({xcode[-1]})' if len(xcode) > 2 else '') if xcode else 'Xcode ?'
    # Since Xcode 26 the Metal compiler is a component downloaded apart from
    # Xcode.app (xcodebuild -downloadComponent MetalToolchain); its build is part
    # of what made the bytes.
    shown = subprocess.run(['xcodebuild', '-showComponent', 'MetalToolchain'], env=metal_env,
                           capture_output=True, text=True).stdout
    fields = dict(line.split(': ', 1) for line in shown.splitlines() if ': ' in line)
    component = (f"MetalToolchain build {fields.get('Build Version', '?').strip()} "
                 f"({fields.get('Toolchain Identifier', '?').strip()})") if fields else 'MetalToolchain build ?'
    return tool, metal_env, f'{metal}; {xcode}; {component}'


def build(tool, metal_env, sdk, deployment, windows, scans, output, compiler):
    ios = sdk != 'macosx'
    deployment = deployment or metal_env.get(
        'IPHONEOS_DEPLOYMENT_TARGET' if ios else 'MACOSX_DEPLOYMENT_TARGET', '16.0' if ios else '13.0')
    target = f'air64-apple-ios{deployment}' if ios else f'air64-apple-macosx{deployment}'
    if sdk == 'iphonesimulator':
        target += '-simulator'
    print('Metal compiler:', ' '.join(tool), 'target:', target, flush=True)
    names = [f'w{window}-s1-scan{scan}.pnpmetallib' for window in sorted(set(windows))
             for scan in sorted(set(scans))] + ['ntt.pnpmetallib']
    lines = []
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='pnp-metallib-') as tmp:
        tmp = pathlib.Path(tmp)
        for name in names:
            source = source_for(name)
            # The file names inside the temporary directory are fixed: the compiler's
            # output does not depend on the directory, so a rebuild gives the same bytes.
            stem = 'ntt' if name == 'ntt.pnpmetallib' else 'profile'
            src, air, lib = [tmp / f'{stem}.{ext}' for ext in ['metal', 'air', 'metallib']]
            src.write_text(source)
            subprocess.run(tool + ['metal', '-target', target, '-c', str(src), '-o', str(air)], env=metal_env, check=True)
            subprocess.run(tool + ['metallib', str(air), '-o', str(lib)], env=metal_env, check=True)
            data = MAGIC + fingerprint(source) + lib.read_bytes()
            if len(data) > 32 << 20:
                raise ValueError(f'{name} exceeds the runtime loader limit')
            pending = output / (name + '.tmp')
            pending.write_bytes(data)
            pending.replace(output / name)
            lines.append(f'{fingerprint(source).hex()}  {hashlib.sha256(data).hexdigest()}  {name}')
            print(name, len(data), flush=True)
    header = ('# Per library: the SHA-256 of the shader source it was compiled from (its PNPMTL01\n'
              '# fingerprint), then the SHA-256 of the library itself. Target ' + target + '.\n'
              f'# compiler: {compiler}\n'
              '# Check: rust/crates/gpu/pnp-metal/tools/build_metallibs.py --check <this directory>;\n'
              '# reproduce with that compiler: build_metallibs.py --verify <this directory>\n')
    (output / 'SOURCES.sha256').write_text(header + '\n'.join(lines) + '\n')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--check', type=pathlib.Path, help='verify the libraries in this directory against the sources')
    p.add_argument('--verify', type=pathlib.Path, help='rebuild with this machine\'s compiler and compare bytes')
    p.add_argument('--sdk', choices=['iphoneos', 'iphonesimulator', 'macosx'])
    p.add_argument('--output', type=pathlib.Path)
    p.add_argument('--deployment-target', help='minimum OS version; defaults to iOS 16.0/macOS 13.0 or deployment environment')
    p.add_argument('--windows', nargs='+', type=int, choices=[4, 8, 10, 12, 14], default=[4, 8])
    p.add_argument('--scan', nargs='+', type=int, choices=[512, 1024], default=[1024])
    args = p.parse_args()
    if args.check:
        sys.exit(check(args.check))
    if args.verify:
        sys.exit(verify(args.verify, args.sdk or 'iphoneos'))
    if not args.sdk or not args.output:
        p.error('--sdk and --output are required to build (or pass --check DIR or --verify DIR)')
    tool, metal_env, compiler = metal_tool(args.sdk)
    build(tool, metal_env, args.sdk, args.deployment_target, args.windows, args.scan, args.output, compiler)


if __name__ == '__main__':
    main()
