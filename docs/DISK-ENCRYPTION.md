# Disk encryption and remote unlock

Encrypt the whole disk with LUKS when installing Debian. This protects what `mail_crypt` does not cover, such as search indexes and the mail database.

**These steps are not covered by the automated tests.** Try a reboot while you still have console access, ideally before you depend on the server.

## Installing

Use the Debian 13 installer, through your provider's console or rescue system. At partitioning choose "Guided - use entire disk and set up encrypted LVM", and choose a long passphrase. Keep a copy of it somewhere other than the server.

## Installing from a rescue system

If the graphical installer is unusable (for example a JNLP remote console with no working current JRE), the same layout can be built over SSH in the provider's RAM rescue system. This destroys everything on `/dev/sda`; adjust disk and interface names for other hardware.

Make a dedicated unlock key on your computer, separate from the `deploy` login key:

    ssh-keygen -t ecdsa -b 384 -f ~/.ssh/mail_unlock -C "mail disk unlock"

In rescue, as root:

    apt-get update && apt-get install -y debootstrap cryptsetup lvm2 gdisk dosfstools e2fsprogs
    swapoff -a
    blkdiscard -f /dev/sda || dd if=/dev/zero of=/dev/sda bs=4M status=progress
    sgdisk --zap-all /dev/sda
    sgdisk --new=1:0:+512M --typecode=1:ef00 --new=2:0:+1G \
           --typecode=2:8300 --new=3:0:0 --typecode=3:8309 /dev/sda
    partprobe /dev/sda; udevadm settle
    mkfs.vfat -F 32 -n ESP /dev/sda1
    mkfs.ext4 -F -L boot /dev/sda2
    cryptsetup luksFormat --type luks2 --label cryptroot \
      --cipher aes-xts-plain64 --key-size 512 --hash sha256 \
      --pbkdf argon2id --pbkdf-memory 524288 /dev/sda3
    cryptsetup open /dev/sda3 cryptroot
    pvcreate /dev/mapper/cryptroot
    vgcreate vg0 /dev/mapper/cryptroot
    lvcreate -L 4G -n swap vg0
    lvcreate -l 100%FREE -n root vg0
    mkfs.ext4 -F -L root /dev/vg0/root
    mkswap -L swap /dev/vg0/swap

These are the recommended options: LUKS2, AES-256-XTS (`--key-size 512` is two 256-bit keys, not AES-512), SHA-256 and Argon2id. `--pbkdf-memory 524288` is KiB and caps Argon2 at 512 MiB for comfortable initramfs unlock; without it cryptsetup benchmarks and may use up to 1 GiB. PBKDF2 is the old fallback; other XTS ciphers or `argon2i` are alternatives. Leave `--sector-size` unset. XTS gives confidentiality, not tamper detection. Swap is encrypted because it is inside LUKS. `luksFormat` only writes a header and does not erase old data, hence the `blkdiscard`/`dd`. Add a second passphrase (`cryptsetup luksAddKey`) and keep an offline header backup (`cryptsetup luksHeaderBackup`) if you can.

Now mount and install into the chroot:

    mount /dev/vg0/root /mnt
    mkdir -p /mnt/boot/efi
    mount /dev/sda2 /mnt/boot
    mount /dev/sda1 /mnt/boot/efi
    debootstrap --arch=amd64 trixie /mnt http://deb.debian.org/debian
    for d in proc sys dev run; do mount --rbind /$d /mnt/$d; done
    cp -L /etc/resolv.conf /mnt/etc/resolv.conf
    ROOT=$(blkid -s UUID -o value /dev/vg0/root)
    BOOT=$(blkid -s UUID -o value /dev/sda2)
    ESP=$(blkid -s UUID -o value /dev/sda1)
    LUKS=$(blkid -s UUID -o value /dev/sda3)
    printf 'UUID=%s / ext4 errors=remount-ro 0 1\nUUID=%s /boot ext4 defaults 0 2\nUUID=%s /boot/efi vfat umask=0077 0 1\n/dev/vg0/swap none swap sw 0 0\n' "$ROOT" "$BOOT" "$ESP" > /mnt/etc/fstab
    printf 'cryptroot UUID=%s none luks,discard\n' "$LUKS" > /mnt/etc/crypttab
    chroot /mnt /bin/bash

`discard` passes TRIM to the SSD; omit it if that metadata matters. Inside the chroot:

    export DEBIAN_FRONTEND=noninteractive
    rm -f /etc/apt/sources.list
    printf '%s\n' \
      'deb http://deb.debian.org/debian trixie main non-free-firmware' \
      'deb http://deb.debian.org/debian trixie-updates main non-free-firmware' \
      'deb http://security.debian.org/debian-security trixie-security main non-free-firmware' \
      > /etc/apt/sources.list
    echo mail > /etc/hostname
    printf '127.0.0.1 localhost\n127.0.1.1 mail\n::1 ip6-localhost ip6-loopback\n' > /etc/hosts
    apt-get update
    apt-get install -y --no-install-recommends \
      linux-image-amd64 initramfs-tools grub-efi-amd64 cryptsetup cryptsetup-initramfs \
      lvm2 dropbear-initramfs openssh-server ifupdown dhcpcd-base \
      sudo adduser python3 ca-certificates zstd util-linux locales tzdata

`zstd` is required by Debian 13's `initramfs-tools` but missing from a minimal debootstrap; `util-linux` supplies `swapon`. Use `dhcpcd-base`, not `isc-dhcp-client`, which has no security support; the `ifupdown` DHCP stanza below uses it, and the playbook's unbound role adds `nohook resolv.conf` to `/etc/dhcpcd.conf` so it leaves DNS to Unbound. Neither `console-setup` nor `keyboard-configuration` is needed for an SSH-only server, because the passphrase is typed on your computer. For English messages with German dates and Berlin time, add:

    sed -i -E 's/^# *(en_US\.UTF-8 UTF-8|de_DE\.UTF-8 UTF-8)/\1/' /etc/locale.gen
    locale-gen && update-locale LANG=en_US.UTF-8 LC_TIME=de_DE.UTF-8
    ln -sf /usr/share/zoneinfo/Europe/Berlin /etc/localtime

`LC_TIME` takes effect at the next login. For networking after boot use a drop-in; the initramfs does not read it:

    printf 'auto lo\niface lo inet loopback\n\nsource /etc/network/interfaces.d/*\n' > /etc/network/interfaces
    printf 'auto eno1\niface eno1 inet dhcp\niface eno1 inet6 auto\n' > /etc/network/interfaces.d/eno1

Do not take the interface name from `ip link` inside rescue or the chroot: that is the rescue kernel's NIC, often `eth0`. Installed udev names onboard Ethernet `eno1`, `eno2`, and so on. For a static address use static stanzas and set `IP=<address>::<gateway>:<netmask>:<hostname>` in `/etc/initramfs-tools/initramfs.conf`.

Set the sshd port (56789 as before on `hau`), create `deploy`, and configure remote unlock before first boot:

    printf 'Port 56789\n' > /etc/ssh/sshd_config.d/10-port.conf
    adduser --disabled-password --gecos "" deploy
    usermod -aG sudo deploy
    install -d -o deploy -g deploy -m 700 /home/deploy/.ssh
    printf '%s\n' '<paste deploy public key>' > /home/deploy/.ssh/authorized_keys
    chown -R deploy:deploy /home/deploy/.ssh
    chmod 600 /home/deploy/.ssh/authorized_keys
    echo 'deploy ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/deploy
    chmod 440 /etc/sudoers.d/deploy
    cat > /etc/dropbear/initramfs/authorized_keys <<'EOF'
    no-port-forwarding,no-agent-forwarding,no-x11-forwarding,command="/usr/bin/cryptroot-unlock" ecdsa-sha2-nistp384 AAAA... you@example
    EOF
    chmod 600 /etc/dropbear/initramfs/authorized_keys
    echo 'DROPBEAR_OPTIONS="-p 2222 -s -j -k"' > /etc/dropbear/initramfs/dropbear.conf
    sed -i -E 's/^#?MODULES=.*/MODULES=most/' /etc/initramfs-tools/initramfs.conf
    sed -i -E '/^IP=/d' /etc/initramfs-tools/initramfs.conf
    echo 'IP=dhcp' >> /etc/initramfs-tools/initramfs.conf

In `authorized_keys`, paste the `mail_unlock.pub` line after the forced-command options. Install both UEFI boot paths, rebuild the initramfs, generate the menu, check, and unmount:

    grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=debian --recheck /dev/sda
    grub-install --target=x86_64-efi --efi-directory=/boot/efi --removable --recheck /dev/sda
    update-initramfs -u -k all
    update-grub
    KVER=$(ls /boot/vmlinuz-* | sort -V | tail -1 | sed 's#.*/vmlinuz-##')
    lsinitramfs /boot/initrd.img-$KVER | grep -Ei 'dropbear|cryptroot|cryptsetup|lvm'
    grep -E '^(menuentry|linux|initrd)' /boot/grub/grub.cfg | head
    exit
    sync
    umount -R /mnt || umount -R -l /mnt
    vgchange -an vg0
    cryptsetup close cryptroot

If the first `grub-install` cannot write NVRAM from rescue, add `--no-nvram`; the removable path still boots. The extra mounts under `/mnt` (`tmpfs`, `rpc_pipefs`, ...) are pseudo-filesystems; the lazy unmount covers a busy target. If the machine stops at `grub>` instead of the menu, `update-grub` usually ran without `/boot`: from rescue remount, chroot and rerun both `grub-install` commands and `update-grub`. At a `grub>` prompt, `configfile (hd0,gpt2)/grub/grub.cfg` may boot once.

Switch the provider from rescue to booting from disk, reboot, and unlock from your computer:

    ssh -i ~/.ssh/mail_unlock -p 2222 root@mail.example.org

`IP-Config` lines listing `rootserver`, `rootpath` and `filename` are provider DHCP options and are ignored for mounting. Once booted normally, verify:

    lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINTS
    sudo cryptsetup status cryptroot
    findmnt / /boot /boot/efi
    swapon --show

Only `/boot` and `/boot/efi` stay outside the `cryptroot` container. `swapon` may show `/dev/dm-1` instead of `/dev/mapper/vg0-swap`; that is normal. Reboot and unlock once more while rescue is still available.

## Unlocking over SSH after a reboot

An encrypted server waits at boot for the passphrase. A small SSH server in the initramfs lets you enter it remotely.

    apt install dropbear-initramfs

Allow only your key, and only the unlock command, in `/etc/dropbear/initramfs/authorized_keys`:

    no-port-forwarding,no-agent-forwarding,no-x11-forwarding,command="/usr/bin/cryptroot-unlock" ecdsa-sha2-nistp384 AAAA... you@example

Set a separate port, so that SSH clients do not confuse this host key with the normal one, in `/etc/dropbear/initramfs/dropbear.conf`:

    DROPBEAR_OPTIONS="-p 2222 -s -j -k"

If the server has a static address rather than DHCP, set it in `/etc/initramfs-tools/initramfs.conf` (`IP=<address>::<gateway>:<netmask>:<hostname>`). Then rebuild, and test:

    update-initramfs -u
    reboot

From your computer:

    ssh -p 2222 root@mail.example.org

and enter the passphrase. After that, the server continues to boot.

Port 2222 is only open during that boot phase. Sovereign's firewall starts afterwards and does not allow it.

## Afterwards

Automatic reboots stay off by default, because each one waits for this unlock. If you want them anyway, see `unattended_upgrades_automatic_reboot` in [ADMINISTRATION.md](ADMINISTRATION.md#operations).
