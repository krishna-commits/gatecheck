
## Row 1: Trivy | Install and run Trivy
Tool says: Weakened (--ignore-unfixed)
https://github.com/kubermatic/kubelb/blob/d4e12cdf822c644dbddb5e48d8433a3b902e4b16/.github/workflows/release-vuln-scan.yml
on: {pull_request: {branches: [release/v*]}}
job: scan  job continue-on-error: None
```yaml
name: Install and run Trivy
run: "curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/cfa322ed23f2e33ef1632ae3a5a8c7172f06a5c3/contrib/install.sh\
  \ | sh -s -- -b /usr/local/bin v0.69.2\nEXIT_CODE=0\nfor img in kubelb-manager:scan\
  \ kubelb-ccm:scan; do\n  echo \"=== Scanning ${img} ===\"\n  trivy image --exit-code\
  \ 1 --severity HIGH,CRITICAL --ignore-unfixed \\\n    --format table \"${img}\"\
  \ || EXIT_CODE=1\ndone\necho \"=== Scanning CLI binary ===\"\ntrivy rootfs --exit-code\
  \ 1 --severity HIGH,CRITICAL --ignore-unfixed \\\n  --format table cli/bin/kubelb\
  \ || EXIT_CODE=1\nexit $EXIT_CODE\n"
```

## Row 2: Trivy | Run Trivy vulnerability scanner on dev-latest-el9
Tool says: Blocking (--exit-code non-zero)
https://github.com/percona/percona-docker/blob/5f93db23a79b8a7ac4ad346e7866aadf81a4f4a1/.github/workflows/trivy_scan_pmm.yml
on: {pull_request: {branches: [main]}, push: {branches: [main]}, schedule: [{cron: 0 0
        * * *}]}
job: trivy_scan  job continue-on-error: None
```yaml
name: Run Trivy vulnerability scanner on dev-latest-el9
run: 'trivy image --exit-code 1 --severity HIGH,CRITICAL --no-progress perconalab/pmm-server:dev-latest-el9

  '
```

## Row 3: Trivy | Scan tested image vulnerabilities
Tool says: Blocking (--exit-code non-zero)
https://github.com/AndrewDryga/emisar/blob/c2f28ecb37d3fec914b98add3be64bb1c0a76030/.github/workflows/ci.yml
on: {pull_request: {branches: [main]}, workflow_call: {outputs: {packs_release: {description: Whether
          CD must publish the pack registry., value: '${{ jobs.changes.outputs.packs_release
          }}'}}}}
job: portal-image  job continue-on-error: None
```yaml
name: Scan tested image vulnerabilities
run: trivy image --exit-code 1 --severity HIGH,CRITICAL --ignorefile .trivyignore.yaml
  emisar/portal:ci
```

## Row 4: Trivy | Run Trivy on image ${{ matrix.version }}
Tool says: Advisory (exit-code not set (default 0))
https://github.com/keitaroinc/docker-ckan/blob/a5572ec4b22d765c2057f2fe0e8c75d5e9c96620/.github/workflows/ci.yml
on: {pull_request: {branches: [master]}, schedule: [{cron: 28 3 * * 5}]}
job: security_scan  job continue-on-error: None
```yaml
name: Run Trivy on image ${{ matrix.version }}
uses: aquasecurity/trivy-action@v0.36.0
with:
  image-ref: internal/ckan/${{ matrix.version }}:${{ github.sha }}
  format: sarif
  output: trivy-results.sarif
  ignore-unfixed: true
  severity: CRITICAL,HIGH
```

## Row 5: Trivy | Run Trivy vulnerability scanner in fs mode
Tool says: Advisory (exit-code not set (default 0))
https://github.com/jouve/charts/blob/882658e74c4a0ef197defa058e91f8a3837e0314/.github/workflows/lint.yaml
on: {pull_request: {branches: [main]}, push: {branches: [main]}}
job: trivy  job continue-on-error: None
```yaml
name: Run Trivy vulnerability scanner in fs mode
uses: aquasecurity/trivy-action@v0.36.0
with:
  scan-type: fs
  scan-ref: .
  trivy-config: trivy.yaml
```

## Row 6: Trivy | Security scan the built images
Tool says: Unknown (reusable workflow: enforcement depends on the caller)
https://github.com/Shiritai/sanity-gravity/blob/974ecd6194a43382a43dc548b524d7170a20d462/.github/workflows/_build-and-verify.yml
on: {workflow_call: {inputs: {arch: {description: Target architecture (amd64 or arm64),
        required: true, type: string}, tags: {description: 'JSON array of the final
          image tags to build, test and scan; may be empty', required: true, type: string},
      verify: {description: 'false skips the job, for a change that needs no image
          and no daemon test', required: true, type: boolean}}}}
job: build-and-verify  job continue-on-error: None
```yaml
name: Security scan the built images
run: "FAILED=0\nfor tag in $(echo '${{ inputs.tags }}' | jq -r '.[]'); do\n  echo\
  \ \"::group::Scanning ${tag}\"\n  # The Antigravity IDE ships as a vendor-bundled\
  \ Electron/VS Code\n  # fork: resources/app carries npm packages we neither choose\
  \ nor\n  # can patch, so the only fix is a newer IDE build - which is what\n  #\
  \ the version pin in plugins/agents/ag/Dockerfile is for. OS\n  # packages and the\
  \ rest of every image stay in scope, and images\n  # without that directory are\
  \ unaffected by the skip.\n  trivy image --exit-code 1 --ignore-unfixed \\\n   \
  \ --skip-dirs usr/share/antigravity-ide/resources/app \\\n    --pkg-types os,library\
  \ --severity CRITICAL,HIGH \\\n    \"sanity-gravity:${tag}\" || FAILED=1\n  echo\
  \ \"::endgroup::\"\ndone\nexit $FAILED\n"
```

## Row 7: Trivy | Run Trivy blocking vulnerability gate
Tool says: Weakened (ignore-unfixed: true)
https://github.com/grcengineering/gigachad-grc/blob/e61e39b64a779e3ba931aba40d3bb00458e1324d/.github/workflows/security.yml
on: {pull_request: {branches: [main, develop]}, push: {branches: [main, develop]}, schedule: [
    {cron: 0 2 * * *}]}
job: container  job continue-on-error: None
```yaml
name: Run Trivy blocking vulnerability gate
uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25
with:
  image-ref: grc-${{ matrix.service }}:scan
  scanners: vuln
  format: table
  severity: CRITICAL,HIGH
  exit-code: '1'
  ignore-unfixed: true
  cache: false
  trivyignores: .trivyignore
```

## Row 8: Trivy | Scan CLI binary for vulnerabilities
Tool says: Weakened (--ignore-unfixed)
https://github.com/kubermatic/kubelb/blob/d4e12cdf822c644dbddb5e48d8433a3b902e4b16/.github/workflows/release.yml
on: {push: {tags: [v*, addons-v*]}, workflow_dispatch: {inputs: {addons_version: {description: 'Addons
          chart version (for addons release type, e.g., v0.3.0)', required: false,
        type: string}, dry_run: {default: false, description: Dry run - build but
          don't push artifacts, required: false, type: boolean}, release_type: {default: full,
        description: Type of release to perform, options: [full, addons], required: true,
        type: choice}, skip_vulnerability_scans: {default: false, description: Skip
          vulnerability scanning (for testing only), required: false, type: boolean},
      tag: {description: 'Tag to release (e.g., v1.0.0-rc.1)', required: false, type: string}}}}
job: release  job continue-on-error: None
```yaml
name: Scan CLI binary for vulnerabilities
if: ${{ !inputs.skip_vulnerability_scans }}
run: "trivy rootfs --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed \\\n  --format\
  \ table dist/kubelb-cli_linux_amd64*/kubelb\n"
```

## Row 9: Trivy | Scan gateway image
Tool says: Weakened (blocks on CRITICAL only)
https://github.com/beautifulplanet/SafePaw/blob/ab23f861a49a39f681da4bb0cff7d4759de6313f/.github/workflows/ci.yml
on: {pull_request: {branches: [main]}, push: {branches: [main]}}
job: docker  job continue-on-error: None
```yaml
name: Scan gateway image
run: trivy image --exit-code 1 --severity CRITICAL --ignore-unfixed safepaw-gateway:ci
```

## Row 10: Trivy | Scan Docker image
Tool says: Unenforceable (only runs on schedule,workflow_dispatch)
https://github.com/SeaweedbrainCY/zero-totp/blob/ec0c5dfec0f86f284f985067ed5f13f8d8c8f1f9/.github/workflows/scheduled_trivy_scan.yml
on: {schedule: [{cron: 0 12 * * 1}], workflow_dispatch: null}
job: api-docker-security-scan  job continue-on-error: None
```yaml
name: Scan Docker image
run: trivy image --exit-code 1 --severity CRITICAL,HIGH --no-progress --ignorefile
  ./.trivyignore.yaml --show-suppressed --ignore-unfixed ghcr.io/${{ secrets.USERNAME_GITHUB
  }}/zero-totp-api:latest
```
job: frontend-docker-security-scan  job continue-on-error: None
```yaml
name: Scan Docker image
run: trivy image --exit-code 1 --severity CRITICAL,HIGH  --ignorefile ./.trivyignore.yaml
  --show-suppressed --no-progress --ignore-unfixed ghcr.io/${{ secrets.USERNAME_GITHUB
  }}/zero-totp-frontend:latest
```

## Row 11: Trivy | Generate image SBOMs
Tool says: Not a gate (SBOM / licence / report generation)
https://github.com/gokulapap/Reconator/blob/db1a87f03776d0e8b003de6a050461d7b6402bf2/.github/workflows/ci.yml
on: {pull_request: null, push: {branches: [master, main]}}
job: docker  job continue-on-error: None
```yaml
name: Generate image SBOMs
run: 'mkdir -p security-artifacts

  trivy image --format cyclonedx --output security-artifacts/backend.cdx.json --timeout
  10m reconator/backend:local

  trivy image --format cyclonedx --output security-artifacts/web.cdx.json --timeout
  10m reconator/web:local

  trivy image --format cyclonedx --output security-artifacts/toolbox.cdx.json --timeout
  10m reconator/toolbox:local

  '
```

## Row 12: Trivy | Run Trivy vulnerability scanner (Config files)
Tool says: Advisory (exit-code: 0)
https://github.com/naruyaizumi/liora/blob/a6147a86697f56fdf87ead43a5bf64dc9729ca53/.github/workflows/ci.yml
on: {pull_request: {branches: [main], paths: [src/**/*.js, '*.js', package.json, install.sh,
      src/lib/shell/**/*.sh]}, push: {branches: [main], paths: [src/**/*.js, '*.js',
      package.json, install.sh, src/lib/shell/**/*.sh]}}
job: trivy-scan  job continue-on-error: None
```yaml
name: Run Trivy vulnerability scanner (Config files)
uses: aquasecurity/trivy-action@master
with:
  scan-type: config
  scan-ref: .
  format: json
  output: trivy-config-results.json
  exit-code: '0'
```

## Row 13: Trivy | Run trivy in fs mode and generate report
Tool says: Advisory (exit-code not set (default 0))
https://github.com/finos/htc-grid/blob/b496f2f3598226c2600f364ab782212885835f2b/.github/workflows/iac_scan.yaml
on: [push, pull_request]
job: trivy  job continue-on-error: None
```yaml
name: Run trivy in fs mode and generate report
uses: aquasecurity/trivy-action@master
with:
  scan-type: fs
  ignore-unfixed: true
  trivy-config: .github/conf/trivy.yaml
  trivyignores: .github/conf/.trivyignore
env:
  TRIVY_OUTPUT: ${{ env.TRIVY_REPORT_FILE }}
```

## Row 14: Trivy | Scan Docker image
Tool says: Unenforceable (only runs on schedule,workflow_dispatch)
https://github.com/SeaweedbrainCY/zero-totp/blob/ec0c5dfec0f86f284f985067ed5f13f8d8c8f1f9/.github/workflows/scheduled_trivy_scan.yml
on: {schedule: [{cron: 0 12 * * 1}], workflow_dispatch: null}
job: api-docker-security-scan  job continue-on-error: None
```yaml
name: Scan Docker image
run: trivy image --exit-code 1 --severity CRITICAL,HIGH --no-progress --ignorefile
  ./.trivyignore.yaml --show-suppressed --ignore-unfixed ghcr.io/${{ secrets.USERNAME_GITHUB
  }}/zero-totp-api:latest
```
job: frontend-docker-security-scan  job continue-on-error: None
```yaml
name: Scan Docker image
run: trivy image --exit-code 1 --severity CRITICAL,HIGH  --ignorefile ./.trivyignore.yaml
  --show-suppressed --no-progress --ignore-unfixed ghcr.io/${{ secrets.USERNAME_GITHUB
  }}/zero-totp-frontend:latest
```

## Row 15: Trivy | Scan image
Tool says: Blocking (--exit-code non-zero)
https://github.com/Tarow/nix-podman-stacks/blob/8db87158a73c7982a4e1bd9a5ee022b2c50f2a2e/.github/workflows/trivy.yaml
on: {pull_request: {paths: ['**.nix']}, workflow_dispatch: null}
job: trivy-scan  job continue-on-error: None
```yaml
name: Scan image
run: "set -euo pipefail\nIMG=\"${{ matrix.image }}\"\nSAFE_NAME=\"${{ steps.safe-name.outputs.safe_name\
  \ }}\"\nmkdir -p trivy-results\n\nOUTPUT_TXT=\"trivy-results/trivy-$SAFE_NAME.txt\"\
  \nOUTPUT_SARIF=\"trivy-results/trivy-$SAFE_NAME.sarif\"\n\necho \"IMAGE=$IMG\" >\
  \ \"$OUTPUT_TXT\"\n\necho \"\U0001F512 Generating SARIF for $IMG\"\ntrivy image\
  \ --format sarif --output \"$OUTPUT_SARIF\" \"$IMG\"\n\necho \"\U0001F50D Scanning\
  \ $IMG (table output)\"\ntrivy image --exit-code 1 --severity CRITICAL,HIGH --format\
  \ table \"$IMG\" | tee -a \"$OUTPUT_TXT\"\n"
```

## Row 16: Trivy | Trivy scan operator image
Tool says: Unenforceable (only runs on schedule,workflow_dispatch)
https://github.com/PalenaAI/litellm-operator/blob/caf97b88291a9caf732c80b73e9ec7bd6aa10d11/.github/workflows/scheduled.yml
on: {schedule: [{cron: 0 6 * * 1}], workflow_dispatch: null}
job: trivy-published  job continue-on-error: None
```yaml
name: Trivy scan operator image
env:
  IMAGE_REF: ${{ steps.img.outputs.operator }}
run: "trivy image --exit-code 1 \\\n  --severity HIGH,CRITICAL \\\n  --ignore-unfixed\
  \ \\\n  --format sarif \\\n  --output trivy-operator.sarif \\\n  \"$IMAGE_REF\"\n"
```

## Row 17: Trivy | Generate all-severity Trivy SARIF
Tool says: Advisory (exit-code: 0)
https://github.com/grcengineering/gigachad-grc/blob/e61e39b64a779e3ba931aba40d3bb00458e1324d/.github/workflows/security.yml
on: {pull_request: {branches: [main, develop]}, push: {branches: [main, develop]}, schedule: [
    {cron: 0 2 * * *}]}
job: container  job continue-on-error: None
```yaml
name: Generate all-severity Trivy SARIF
if: always()
uses: aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25
with:
  image-ref: grc-${{ matrix.service }}:scan
  scanners: vuln
  format: sarif
  output: trivy-${{ matrix.service }}.sarif
  severity: UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL
  exit-code: '0'
  ignore-unfixed: true
  cache: false
  trivyignores: .trivyignore
```

## Row 18: Trivy | Scan Debian closure and final shipped Go/Python bytes
Tool says: Not a gate (SBOM / licence / report generation)
https://github.com/AndrewDryga/emisar/blob/c2f28ecb37d3fec914b98add3be64bb1c0a76030/.github/workflows/ci.yml
on: {pull_request: {branches: [main]}, workflow_call: {outputs: {packs_release: {description: Whether
          CD must publish the pack registry., value: '${{ jobs.changes.outputs.packs_release
          }}'}}}}
job: admin-diagnostics  job continue-on-error: None
```yaml
name: Scan Debian closure and final shipped Go/Python bytes
run: "set -euo pipefail\n# Preserve raw findings. Scanner errors still fail this command;\
  \ the\n# mandatory classifier blocks every unassessed HIGH/CRITICAL finding.\ntrivy\
  \ sbom --exit-code 0 --severity HIGH,CRITICAL \\\n  --list-all-pkgs --format json\
  \ --output /tmp/emisar-admin-diagnostics-scan.json \\\n  /tmp/emisar-admin-diagnostics.cdx.json\n\
  jq -e 'any(.Results[]; .Type == \"debian\" and (.Packages | length) > 0)' /tmp/emisar-admin-diagnostics-scan.json\n\
  jq -e '[.Results[] | select(.Type == \"debian\") | .Packages[]] |\n  any(.Name ==\
  \ \"libc6\" and .SrcName == \"glibc\") and\n  any(.Name == \"libssl3\" and .SrcName\
  \ == \"openssl\") and\n  any(.Name == \"ntpsec\" and .SrcName == \"ntpsec\") and\n\
  \  any(.Name == \"sysstat\" and .SrcName == \"sysstat\")' /tmp/emisar-admin-diagnostics-scan.json\n\
  jq '[.Results[] | {Target,Type,package_count:(.Packages | length)}]' /tmp/emisar-admin-diagnostics-scan.json\n\
  jq '[.Results[] | .Type as $type | .Vulnerabilities[]? |\n  {type:$type,VulnerabilityID,PkgName,InstalledVersion,FixedVersion,Severity,Title}]'\
  \ \\\n  /tmp/emisar-admin-diagnostics-scan.json\ngo run ./tools/cmd/ci diagnostics-scan\
  \ \"$GITHUB_SHA\" emisar/admin-diagnostics:ci \\\n  /tmp/emisar-admin-diagnostics.cdx.json\
  \ /tmp/emisar-admin-diagnostics-scan.json \\\n  /tmp/emisar-admin-diagnostics-assessments.json\n\
  trivy image --exit-code 1 --severity HIGH,CRITIC```

## Row 19: Trivy | Download trivy db
Tool says: Advisory (trivy CLI without --exit-code (default 0))
https://github.com/Azure/azure-workload-identity/blob/6c252b2e978ca9aef4cba4768124cd2e783cc14a/.github/workflows/scan-vulns.yaml
on: {pull_request: {paths-ignore: [docs/**, '**.md']}, push: {paths-ignore: [docs/**,
      '**.md']}}
job: scan_vulnerabilities  job continue-on-error: None
```yaml
name: Download trivy db
run: "trivy image \\\n  --download-db-only \\\n  --db-repository=ghcr.io/aquasecurity/trivy-db,public.ecr.aws/aquasecurity/trivy-db,docker.io/aquasec/trivy-db\n"
```

## Row 20: Trivy | Trivy image scan (amd64)
Tool says: Weakened (--ignore-unfixed)
https://github.com/Quad4-Software/MeshChatX/blob/4dc714df775a6c5d12efb20631c874b0930aea04/.github/workflows/docker.yml
on: {push: {tags: ['*']}, workflow_dispatch: null, workflow_run: {branches: [master],
    types: [completed], workflows: [CI]}}
job: build  job continue-on-error: None
```yaml
name: Trivy image scan (amd64)
env:
  IMAGE_NAME: ${{ steps.image.outputs.name }}
  IMAGE_DIGEST: ${{ steps.build.outputs.digest }}
run: "set -euo pipefail\n# amd64 layer already pulled above. --ignore-unfixed keeps\
  \ the gate\n# actionable (fails only when a fix exists upstream). openvex.json\n\
  # statements suppress not_affected/fixed findings. IMAGE_DIGEST is\n# the multi-arch\
  \ index. Scanning it through the daemon fails on\n# containerd-store Docker 29 (export\
  \ references unpulled blobs),\n# so resolve the amd64 manifest from the registry\
  \ directly.\ntrivy image --exit-code 1 --severity HIGH,CRITICAL \\\n  --ignore-unfixed\
  \ --vex openvex.json \\\n  --image-src remote --platform linux/amd64 \\\n  \"${IMAGE_NAME}@${IMAGE_DIGEST}\"\
  \n"
```

## Row 21: Trivy | Run Trivy vulnerability scanner (Filesystem)
Tool says: Advisory (exit-code: 0)
https://github.com/naruyaizumi/liora/blob/a6147a86697f56fdf87ead43a5bf64dc9729ca53/.github/workflows/ci.yml
on: {pull_request: {branches: [main], paths: [src/**/*.js, '*.js', package.json, install.sh,
      src/lib/shell/**/*.sh]}, push: {branches: [main], paths: [src/**/*.js, '*.js',
      package.json, install.sh, src/lib/shell/**/*.sh]}}
job: trivy-scan  job continue-on-error: None
```yaml
name: Run Trivy vulnerability scanner (Filesystem)
uses: aquasecurity/trivy-action@master
with:
  scan-type: fs
  scan-ref: .
  format: sarif
  output: trivy-fs-results.sarif
  severity: CRITICAL,HIGH,MEDIUM
  exit-code: '0'
```

## Row 22: Trivy | Run trivy on git repository
Tool says: Advisory (trivy CLI without --exit-code (default 0))
https://github.com/Azure/azure-workload-identity/blob/6c252b2e978ca9aef4cba4768124cd2e783cc14a/.github/workflows/scan-vulns.yaml
on: {pull_request: {paths-ignore: [docs/**, '**.md']}, push: {paths-ignore: [docs/**,
      '**.md']}}
job: scan_vulnerabilities  job continue-on-error: None
```yaml
name: Run trivy on git repository
run: 'trivy fs --format table --ignore-unfixed --skip-dirs website --scanners vuln
  .

  '
```

## Row 23: Trivy | Generate Combined Image Matrix
Tool says: Unknown (reusable workflow: enforcement depends on the caller)
https://github.com/WyriHaximusNet/docker-php/blob/061037dadb5e91a8720fccfba7ef1353b548bedb/.github/workflows/ci.yml
on: {workflow_call: {inputs: {alpine: {description: JSON string with Alpine versions to
          build, required: true, type: string}, debian: {description: JSON string
          with Debian versions to build, required: true, type: string}}}}
job: image-matrix  job continue-on-error: None
```yaml
id: image-matrix
name: Generate Combined Image Matrix
run: "echo \"Generate full image list\"\nphp utils/all-images.php\n\nif [ \"${{ github.event_name\
  \ }}\" == \"schedule\" ] ; then\n  echo \"This is a scheduled run, scanning for\
  \ CVE's\"\n  touch trivy.output\n  php utils/all-image-tags.php | grep -v debian\
  \  | xargs -I % sh -c 'docker pull -q $(php -r \"echo explode(\\\"#\\\", \\\"%\\\
  \")[0];\") && echo \"%|\" || true' >> pullable.list\n  cat pullable.list | xargs\
  \ -I % sh -c 'docker run -v /tmp/trivy:/var/lib/trivy -v /var/run/docker.sock:/var/run/docker.sock\
  \ -t aquasec/trivy:latest --cache-dir /var/lib/trivy image --exit-code 1 --no-progress\
  \ $(php -r \"echo explode(\\\"#\\\", \\\"%\\\")[0];\") >> trivy.output || echo \"\
  %|\"' >> images_with.cves\n  cat trivy.output\n\n  if [ -s \"images_with.cves\"\
  \ ]\n  then\n    echo \"Found images with CVE's in them\"\n    cat images_with.cves\
  \ | xargs -I % php -r 'echo implode(PHP_EOL, explode(\"|\", \"%\")), PHP_EOL;' |\
  \ xargs -I % php -r 'echo explode(\"#\", \"%\")[1], PHP_EOL;' >> images-that-need-updating.list\n\
  \  fi\n\n  echo \"Looking for newer upstream images\"\n  php utils/newer-upstream-images.php\
  \  >> images-that-need-updating.list\n\n  echo \"Building the following images:\"\
  \n  php utils/deduplicate-list.php | jq '.[]'\n\n  printf \"image=%s\" $(php utils/deduplicate-list.php)\
  \ >> $GITHUB_OUTPUT\n  exit 0\nfi\n\necho \"Not in a scheduled run, building all\
  \ ima```

## Row 24: Trivy | Generate bound Debian and shipped runtime SBOM
Tool says: Not a gate (SBOM / licence / report generation)
https://github.com/AndrewDryga/emisar/blob/c2f28ecb37d3fec914b98add3be64bb1c0a76030/.github/workflows/ci.yml
on: {pull_request: {branches: [main]}, workflow_call: {outputs: {packs_release: {description: Whether
          CD must publish the pack registry., value: '${{ jobs.changes.outputs.packs_release
          }}'}}}}
job: admin-diagnostics  job continue-on-error: None
```yaml
name: Generate bound Debian and shipped runtime SBOM
run: "go run ./tools/cmd/ci verify-debian-sbom-decoder\ntrivy image --format cyclonedx\
  \ --output /tmp/emisar-admin-runtime.cdx.json emisar/admin-diagnostics:ci\ngo run\
  \ ./tools/cmd/ci diagnostics-sbom \"$GITHUB_SHA\" emisar/admin-diagnostics:ci \\\
  \n  /tmp/emisar-admin-runtime.cdx.json /tmp/emisar-admin-diagnostics.cdx.json\n"
```

## Row 25: Trivy | Scan images for vulnerabilities
Tool says: Weakened (--ignore-unfixed)
https://github.com/kubermatic/kubelb/blob/d4e12cdf822c644dbddb5e48d8433a3b902e4b16/.github/workflows/release.yml
on: {push: {tags: [v*, addons-v*]}, workflow_dispatch: {inputs: {addons_version: {description: 'Addons
          chart version (for addons release type, e.g., v0.3.0)', required: false,
        type: string}, dry_run: {default: false, description: Dry run - build but
          don't push artifacts, required: false, type: boolean}, release_type: {default: full,
        description: Type of release to perform, options: [full, addons], required: true,
        type: choice}, skip_vulnerability_scans: {default: false, description: Skip
          vulnerability scanning (for testing only), required: false, type: boolean},
      tag: {description: 'Tag to release (e.g., v1.0.0-rc.1)', required: false, type: string}}}}
job: release  job continue-on-error: None
```yaml
name: Scan images for vulnerabilities
if: ${{ !inputs.skip_vulnerability_scans }}
env:
  TRIVY_USERNAME: ${{ secrets.REGISTRY_USER }}
  TRIVY_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}
run: "VERSION=${{ steps.version.outputs.version }}\nEXIT_CODE=0\nfor img in kubelb-manager\
  \ kubelb-ccm; do\n  echo \"=== Scanning quay.io/kubermatic/${img}:${VERSION} ===\"\
  \n  trivy image --exit-code 1 --severity HIGH,CRITICAL --ignore-unfixed \\\n   \
  \ --format table \\\n    \"quay.io/kubermatic/${img}:${VERSION}\" || EXIT_CODE=1\n\
  \  trivy image --exit-code 0 --severity HIGH,CRITICAL --ignore-unfixed \\\n    --format\
  \ sarif --output \"trivy-${img}.sarif\" \\\n    \"quay.io/kubermatic/${img}:${VERSION}\"\
  \ndone\nexit $EXIT_CODE\n"
```

## Row 26: Grype | Fail on fixable HIGH or CRITICAL
Tool says: Blocking (fail-build: true)
https://github.com/Erikvl87/docker-languagetool/blob/ec0f69a20e4be6bffe814e1fb2cc39b50e31d130/.github/workflows/scan.yml
on: {pull_request: {branches: [main], paths-ignore: ['**.md']}, push: {branches: [main],
    paths-ignore: ['**.md']}, schedule: [{cron: 0 4 * * 1}], workflow_dispatch: null}
job: build  job continue-on-error: None
```yaml
name: Fail on fixable HIGH or CRITICAL
uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439
with:
  image: languagetool:scan
  grype-version: ${{ env.GRYPE_VERSION }}
  cache-db: true
  config: .github/grype-image.yaml
  fail-build: true
  only-fixed: true
  severity-cutoff: high
  output-format: table
```

## Row 27: Snyk | Install Snyk CLI
Tool says: Blocking (snyk fails on issues)
https://github.com/ypcrts/fqdn/blob/df16ddc6ea0f9ce2670314faccdda521d25402e8/.github/workflows/snyk.yml
on: {pull_request: null, push: {branches: [develop]}, schedule: [{cron: 18 6 * * 1}]}
job: snyk  job continue-on-error: None
```yaml
name: Install Snyk CLI
uses: snyk/actions/setup@9adf32b1121593767fc3c057af55b55db032dc04
```

## Row 28: Snyk | Test for vulnerabilities
Tool says: Blocking (snyk fails on issues)
https://github.com/ypcrts/fqdn/blob/df16ddc6ea0f9ce2670314faccdda521d25402e8/.github/workflows/snyk.yml
on: {pull_request: null, push: {branches: [develop]}, schedule: [{cron: 18 6 * * 1}]}
job: snyk  job continue-on-error: None
```yaml
name: Test for vulnerabilities
if: env.SNYK_TOKEN != ''
run: snyk test --file=requirements.txt --command="$GITHUB_WORKSPACE/.snyk-venv/bin/python"
```

## Row 29: Checkov | Checkov GitHub Action
Tool says: Blocking (no soft_fail)
https://github.com/jouve/charts/blob/882658e74c4a0ef197defa058e91f8a3837e0314/.github/workflows/lint.yaml
on: {pull_request: {branches: [main]}, push: {branches: [main]}}
job: checkov  job continue-on-error: None
```yaml
name: Checkov GitHub Action
uses: bridgecrewio/checkov-action@v12.3135.0
with:
  output_format: cli,sarif
  output_file_path: console,results.sarif
  framework: github_actions
  directory: .github
```

## Row 30: Grype | Scan LanguageTool distribution (report)
Tool says: Advisory (fail-build: false)
https://github.com/Erikvl87/docker-languagetool/blob/ec0f69a20e4be6bffe814e1fb2cc39b50e31d130/.github/workflows/scan.yml
on: {pull_request: {branches: [main], paths-ignore: ['**.md']}, push: {branches: [main],
    paths-ignore: ['**.md']}, schedule: [{cron: 0 4 * * 1}], workflow_dispatch: null}
job: build  job continue-on-error: None
```yaml
name: Scan LanguageTool distribution (report)
uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439
with:
  image: languagetool:scan
  grype-version: ${{ env.GRYPE_VERSION }}
  cache-db: true
  config: .github/grype-languagetool.yaml
  fail-build: false
  severity-cutoff: negligible
  output-format: sarif
  output-file: grype-languagetool.sarif
```

## Row 31: Gitleaks | Scan repository for secrets
Tool says: Blocking (fails on detected leaks)
https://github.com/ozkancirak/Ration/blob/3b3a6c5f78d37d4dc194626a3330e5a456afcbc9/.github/workflows/ci.yml
on: {pull_request: null, push: {branches: [master, main]}, workflow_dispatch: null}
job: secret-scan  job continue-on-error: None
```yaml
name: Scan repository for secrets
uses: gitleaks/gitleaks-action@v3
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

## Row 32: Grype | Scan image packages (report)
Tool says: Advisory (fail-build: false)
https://github.com/Erikvl87/docker-languagetool/blob/ec0f69a20e4be6bffe814e1fb2cc39b50e31d130/.github/workflows/scan.yml
on: {pull_request: {branches: [main], paths-ignore: ['**.md']}, push: {branches: [main],
    paths-ignore: ['**.md']}, schedule: [{cron: 0 4 * * 1}], workflow_dispatch: null}
job: build  job continue-on-error: None
```yaml
name: Scan image packages (report)
uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439
with:
  image: languagetool:scan
  grype-version: ${{ env.GRYPE_VERSION }}
  cache-db: true
  config: .github/grype-image.yaml
  fail-build: false
  severity-cutoff: negligible
  output-format: sarif
  output-file: grype-image.sarif
```

## Row 33: CodeQL | Perform CodeQL Analysis
Tool says: Unknown (enforced by repository rules, not the YAML)
https://github.com/regseb/castkodi/blob/c6f9fc8cb693850e88c8d706f22cda92bc939435/.github/workflows/ci.yml
on: {pull_request: null, push: null, schedule: [{cron: 3 4 * * 5}]}
job: analyze  job continue-on-error: None
```yaml
name: Perform CodeQL Analysis
uses: github/codeql-action/analyze@6f2ac81f5cd81fe351a197ba0b00d91d03cd2aee
```

## Row 34: Sonar | Analyze with SonarCloud
Tool says: Advisory (step continue-on-error: true)
https://github.com/add-ons/plugin.video.vrt.nu/blob/8778429a5044f690657a4ae50235a2c668ba7a8e/.github/workflows/ci.yml
on: {pull_request_target: {branches: [master], types: [opened, edited, synchronize]},
  push: {branches: [master]}}
job: tests  job continue-on-error: None
```yaml
name: Analyze with SonarCloud
if: contains(matrix.os, 'ubuntu')
uses: SonarSource/sonarcloud-github-action@v3
with:
  args: '-Dsonar.organization=add-ons -Dsonar.projectKey=add-ons_plugin.video.vrt.nu

    '
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
continue-on-error: true
```

## Row 35: Grype | Scan docker security :tag
Tool says: Advisory (fail-build: false)
https://github.com/mattermost/mattermost-cloud/blob/7c18e9db2d615764b53d76cbbbaf53fa569860f2/.github/workflows/release.yml
on: {push: {tags: [v*]}}
job: release  job continue-on-error: None
```yaml
name: Scan docker security :tag
uses: anchore/scan-action@7037fa011853d5a11690026fb85feee79f4c946c
with:
  image: mattermost/mattermost-cloud:${{ steps.version.outputs.VERSION }}
  output-format: table
  only-fixed: true
  fail-build: false
  severity-cutoff: critical
```

## Row 36: Sonar | SonarCloud Scan
Tool says: Advisory (step continue-on-error: true)
https://github.com/BaseAdresseNationale/mes-adresses/blob/7172eda0394ce8b7f54cd959e31363fb18f32fd7/.github/workflows/ci.yml
on: {pull_request: {branches: [master]}, push: {branches: [master]}}
job: sonarcloud  job continue-on-error: None
```yaml
name: SonarCloud Scan
uses: SonarSource/sonarcloud-github-action@master
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
continue-on-error: true
```

## Row 37: Checkov | Checkov
Tool says: Advisory (soft_fail: true)
https://github.com/HariSekhon/GitHub-Actions/blob/2ac6ef2eac7145ff4a7dee1b69ee67627fde052c/.github/workflows/checkov.yaml
on: {pull_request: {branches: [master, main], paths-ignore: ['**/README.md']}, push: {
    branches: [master, main], paths-ignore: ['**/README.md']}, schedule: [{cron: 0
        0 * * 1}], workflow_call: {inputs: {debug: {default: false, required: false,
        type: string}, framework: {default: all, required: false, type: string}}},
  workflow_dispatch: {inputs: {debug: {default: false, required: false, type: boolean}}}}
job: checkov  job continue-on-error: None
```yaml
name: Checkov
id: checkov
uses: bridgecrewio/checkov-action@master
with:
  directory: .
  quiet: true
  soft_fail: true
  framework: ${{ inputs.framework }}
  output_format: sarif
  compact: true
  download_external_modules: true
  log_level: ${{ env.LOG_LEVEL }}
```

## Row 38: Grype | Scan image
Tool says: Blocking (fail-build not set (default true since v3, cutoff medium))
https://github.com/mihai-dinculescu/tapo/blob/8aab1554b19bbde86e324eafe761f8dac16ac5e2/.github/workflows/tapo-rs.yml
on: {pull_request: null, push: {branches: [main], tags: [v*, tapo-mcp-v*]}, workflow_dispatch: null}
job: scan  job continue-on-error: None
```yaml
name: Scan image
uses: anchore/scan-action@v7
with:
  image: ${{ env.REGISTRY }}/${{ env.IMAGE_NAME }}@${{ needs.publish-ghcr.outputs.digest
    }}
  severity-cutoff: high
  only-fixed: true
  output-format: table
```

## Row 39: Semgrep | step1
Tool says: Advisory (step continue-on-error: true)
https://github.com/cvs-health/langfair/blob/2438ced6fedea9fda6fe0e40ee831fe16bffa349/.github/workflows/ci.yaml
on: {pull_request: null, push: {paths-ignore: ['**/*.md', security-insights.yml, .github/ISSUE_TEMPLATE/**,
      assets/**, examples/**, plans/**]}}
job: semgrep  job continue-on-error: None
```yaml
run: semgrep scan --sarif --config auto --config "p/trailofbits" > semgrep.sarif
continue-on-error: true
```

## Row 40: Grype | Scan SBOM
Tool says: Advisory (fail-build: false)
https://github.com/opentracing-contrib/nginx-opentracing/blob/b5a62a3d149c43b79ea1a49a954019faf0c109de/.github/workflows/docker.yml
on: {pull_request: {branches: [master]}, push: {branches: [master], tags: ['v[0-9]+.[0-9]+.[0-9]+']}}
job: build-docker  job continue-on-error: None
```yaml
name: Scan SBOM
id: scan
uses: anchore/scan-action@v7.4.3
with:
  sbom: sbom.json
  only-fixed: true
  add-cpes-if-none: true
  fail-build: false
```

## Row 41: Sonar | SonarCloud Scan
Tool says: Unknown (quality gate not awaited in YAML (may be enforced by a required check))
https://github.com/mundschenk-at/php-typography/blob/5c5faf8ccc689ed44f1d7203cdd6093e08533afe/.github/workflows/ci.yml
on: {pull_request: {types: [opened, synchronize, reopened]}, push: {branches: [main]}}
job: coverage  job continue-on-error: None
```yaml
name: SonarCloud Scan
uses: SonarSource/sonarcloud-github-action@master
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
if: env.SONAR_TOKEN != ''
```

## Row 42: Checkov | Run Checkov
Tool says: Blocking (no soft_fail)
https://github.com/stakater/application/blob/ae946c240a3a5ee6d3833de532123c43fa235645/.github/workflows/ci.yaml
on: {pull_request: {branches: [main], paths-ignore: [README.md, LICENSE]}, workflow_call: {}}
job: checkov  job continue-on-error: None
```yaml
name: Run Checkov
uses: bridgecrewio/checkov-action@6f26dc90000b74feb589a906cdfae540f5119895
with:
  quiet: true
  soft_fail: false
  file: ${{ env.CHART_PATH }}/Chart.yaml
  var_file: ${{ env.CHART_PATH }}/ci/values.yaml
  config_file: ${{ env.CHART_PATH }}/ci/.checkov.yaml
```

## Row 43: Sonar | Upload reports to SonarCloud
Tool says: Unknown (quality gate not awaited in YAML (may be enforced by a required check))
https://github.com/growingio/gio-design/blob/8e7d1820f76e17a7d08df5b45988637c2612bd0c/.github/workflows/ci.yml
on: {pull_request: {types: [opened, synchronize, reopened]}, push: {branches: [master]}}
job: sonar  job continue-on-error: None
```yaml
name: Upload reports to SonarCloud
uses: sonarsource/sonarcloud-github-action@master
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
```

## Row 44: Semgrep | semgrep ci
Tool says: Blocking (semgrep ci / --error)
https://github.com/onflow/cadence/blob/7608ab9871d62be378ff360a5fe43a3949ffe63f/.github/workflows/ci.yml
on: {pull_request: {branches: [master, feature/**, v**]}, push: {branches: [master, feature/**,
      v**]}}
job: semgrep  job continue-on-error: None
```yaml
name: semgrep ci
run: semgrep ci --config semgrep.yaml
```

## Row 45: Grype | Scan generated packages
Tool says: Advisory (fail-build: false)
https://github.com/Ortus-Solutions/docker-commandbox/blob/819e92bbb5a8152f0858950149144c8ba1ffc4d5/.github/workflows/scans.yml
on: {push: {branches: [main]}, schedule: [{cron: 30 5 * * 2}], workflow_dispatch: null}
job: scan  job continue-on-error: None
```yaml
name: Scan generated packages
uses: anchore/scan-action@v7
id: securityscan
with:
  image: ${{ env.DOCKER_IMAGE }}:${{ matrix.BUILD_IMAGE_TAGS }}
  severity-cutoff: high
  fail-build: false
  by-cve: 'true'
  only-fixed: true
```

## Row 46: Grype | Grype scan
Tool says: Blocking (fail-build: true)
https://github.com/rad-security/kbom/blob/ff5e0f20aa8577cdfd12288383201679777b7605/.github/workflows/build.yml
on: {pull_request: null}
job: build  job continue-on-error: None
```yaml
name: Grype scan
id: scan
uses: anchore/scan-action@27805bf3b4e84b4a5c980df22ed233c00390a439
with:
  path: .
  fail-build: true
  severity-cutoff: high
  output-format: sarif
```

## Row 47: Sonar | SonarCloud analysis
Tool says: Unknown (quality gate not awaited in YAML (may be enforced by a required check))
https://github.com/Sunagatov/Iced-Latte-Frontend/blob/5a2a26c3b1c31196fb702e59ef2ace543dd7d6c2/.github/workflows/ci.yml
on: {pull_request: {branches: [development]}, push: {branches: [development]}}
job: build-and-test  job continue-on-error: None
```yaml
name: SonarCloud analysis
uses: SonarSource/sonarcloud-github-action@383f7e52eae3ab0510c3cb0e7d9d150bbaeab838
env:
  SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
with:
  args: '-Dsonar.projectKey=Sunagatov_Iced-Latte-Frontend -Dsonar.organization=zufar
    -Dsonar.sources=src -Dsonar.tests=__tests__ -Dsonar.javascript.lcov.reportPaths=coverage/lcov.info

    '
```

## Row 48: Sonar | SonarCloud Scan
Tool says: Unknown (quality gate not awaited in YAML (may be enforced by a required check))
https://github.com/santoshshinde2012/node-boilerplate/blob/8b7554ea3276a1c028a266e6d1f473e29de737ce/.github/workflows/ci.yml
on: {pull_request: {branches: [main, master, dev, release-*], types: [opened, synchronize,
      reopened]}, push: {branches: [main, master, dev, release-*]}}
job: CI  job continue-on-error: None
```yaml
name: SonarCloud Scan
if: matrix.node-version == '20.x'
uses: SonarSource/sonarcloud-github-action@master
with:
  args: '-Dsonar.host.url=https://sonarcloud.io -Dsonar.organization=santoshshinde2012
    -Dsonar.projectKey=santoshshinde2012_node-boilerplate -Dsonar.projectName=node-boilerplate
    -Dsonar.projectVersion=1.0 -Dsonar.language=ts -Dsonar.sources=src -Dsonar.tests=tests
    -Dsonar.test.inclusions=**/tests/**/*.ts -Dsonar.coverage.exclusions=**/tests/**/*.ts,**/src/server.ts,node_modules/*,coverage/lcov-report/*,jest.config.ts
    -Dsonar.javascript.lcov.reportPaths=coverage/lcov.info -Dsonar.testExecutionReportPaths=coverage/sonar-report.xml
    -Dsonar.sourceEncoding=UTF-8 -Dsonar.verbose=false

    '
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  SONAR_TOKEN: ${{ secrets.SONAR_TOKEN }}
```

## Row 49: Snyk | Run Snyk to check for vulnerabilities
Tool says: Advisory (step continue-on-error: true)
https://github.com/scrrlt/safe-tag/blob/e2807bce378b93e8e5a307e8bc6e689431acdb7f/.github/workflows/ci.yml
on: {pull_request: {branches: [main]}, push: {branches: [main, develop]}, schedule: [
    {cron: 0 2 * * 0}]}
job: security  job continue-on-error: None
```yaml
name: Run Snyk to check for vulnerabilities
uses: snyk/actions/node@master
continue-on-error: true
env:
  SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
```

## Row 50: Gitleaks | Gitleaks
Tool says: Blocking (fails on detected leaks)
https://github.com/zakirkun/guardian-cli/blob/51864a81f484e2826dccd2f60fd181a040585962/.github/workflows/ci.yml
on: {pull_request: null, push: {branches: [main]}}
job: secret-scan  job continue-on-error: None
```yaml
name: Gitleaks
uses: gitleaks/gitleaks-action@v2
env:
  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
