# Isolated real-service run

`drive.py` runs **inside the app container** against real SFTP (atmoz/sftp), FTP and FTPS (pyftpdlib), S3 (moto server) and SMB (dperson/samba) services on a private network, with `fake_vault.py` standing in for the secrets app (same two routes, one behaviour per secret-name prefix). It asserts, per protocol: known-file read, `EROFS` on every write path, `ENOTCONN` + sticky `disconnected` after killing rclone, explicit unmount, removal, plus distinct sanitized error codes, the approval resume path, the audience gate, and an app-process restart with a live mount.

Setup (rootful or rootless podman/docker; needs `/dev/fuse` and `SYS_ADMIN`; no host grant involved, nothing is mounted outside the container):

```bash
docker build -t fs-it -f container/Dockerfile .
docker network create fs-it
# services: atmoz/sftp (users bob:pw123 / key:<pubkey>), dperson/samba (-u "bob;pw123" -s "share;/share;yes;no;no;bob"),
# a python:3.12-slim running pyftpdlib on 2121 (plain) and 2122 (FTPS, CA in /ca.crt) and `moto_server -p 5000`
# app: docker run --network fs-it --device /dev/fuse --cap-add SYS_ADMIN \
#   -e FAKE_VAULT_KEY=awsk_it -e FAKE_VAULT_VALUES=/values.json -e AW_APP_PROXY_TOKEN=it-token -e AW_VAULT_URL=http://127.0.0.1:9131 -e AW_VAULT_KEY=awsk_it fs-it \
#   sh -c 'mkdir -p /mnt/remote-mounts && mount --bind /mnt/remote-mounts /mnt/remote-mounts && mount --make-shared /mnt/remote-mounts && (python /fake_vault.py 9131 &); while true; do python -m filesystem_app; sleep 1; done'
docker exec app python /drive.py
```

Not covered here: propagation to other containers/agents and the real vault (see docs/aw-app-filesystem.md, Known gaps).

Authorization: the app refuses every route except `/healthz` without core's `X-AW-Proxy-Token` plus `X-AW-Identity-Kind: user` and a subject. `drive.py` sends those from `AW_APP_PROXY_TOKEN` and first runs `auth_checks()` (the QA sequence with no/forged/wrong/api_key/scoped proof). To repeat it from an unauthenticated sibling on the private network: `docker run --rm --network fs-it -e AW_IT_AUTH_ONLY=1 -e AW_APP_PROXY_TOKEN=it-token -v $PWD/tests/integration/drive.py:/drive.py python:3.12-slim sh -c 'sed -i "s#127.0.0.1:8090#app:8090#" /drive.py && python /drive.py'` (that path only checks denial; filesystem side effects are asserted in-container).
