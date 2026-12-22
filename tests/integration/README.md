# Isolated real-service run

`drive.py` runs **inside the app container** against real SFTP (atmoz/sftp), FTP and FTPS (pyftpdlib), S3 (moto server) and SMB (dperson/samba) services on a private network, with `fake_vault.py` standing in for the secrets app (same two routes, one behaviour per secret-name prefix). It asserts, per protocol: known-file read, `EROFS` on every write path, `ENOTCONN` + sticky `disconnected` after killing rclone, explicit unmount, removal, plus distinct sanitized error codes, the approval resume path, the audience gate, and an app-process restart with a live mount.

Setup (rootful or rootless podman/docker; needs `/dev/fuse` and `SYS_ADMIN`; no host grant involved, nothing is mounted outside the container):

```bash
docker build -t fs-it -f container/Dockerfile .
docker network create fs-it
# services: atmoz/sftp (users bob:pw123 / key:<pubkey>), dperson/samba (-u "bob;pw123" -s "share;/share;yes;no;no;bob"),
# a python:3.12-slim running pyftpdlib on 2121 (plain) and 2122 (FTPS, CA in /ca.crt) and `moto_server -p 5000`
# app: docker run --network fs-it --device /dev/fuse --cap-add SYS_ADMIN \
#   -e FAKE_VAULT_KEY=awsk_it -e FAKE_VAULT_VALUES=/values.json -e AW_VAULT_URL=http://127.0.0.1:9131 -e AW_VAULT_KEY=awsk_it fs-it \
#   sh -c 'mkdir -p /mnt/remote-mounts && mount --bind /mnt/remote-mounts /mnt/remote-mounts && mount --make-shared /mnt/remote-mounts && (python /fake_vault.py 9131 &); while true; do python -m filesystem_app; sleep 1; done'
docker exec app python /drive.py
```

Not covered here: propagation to other containers/agents and the real vault (see docs/aw-app-filesystem.md, Known gaps).
