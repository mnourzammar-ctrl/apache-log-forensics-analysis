# Screenshots

Add your own lab screenshots here, named to match the README references:

1. `01-log-directory-structure.png` — output of `ls /var/log` and `ls /var/log/apache2`
2. `02-permission-denied.png` — `cat access.log` failing with `Permission denied`
3. `03-sudo-not-permitted.png` — `sudo cat access.log` failing with the sudoers message, and `su root` auth failure
4. `04-ssh-root-denied.png` — `ssh root@<target-ip>` being rejected
5. `05-evidence-found.png` — the relevant line(s) from `access.log.1` showing the IP and requested file

Tip: crop out any sensitive session details (usernames/hostnames you don't want public) before publishing.
