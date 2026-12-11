#!/bin/sh
PATH=$PATH:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin

V="$(mount | grep veracryfox_aux_mnt)"
[ "$V" ] && echo "Error: All volumes must be dismounted first." 1>&2 && exit 1

removal_failed() {
	echo "Error: File removal failed, please run the script with elevated privileges." 1>&2 && exit 1
}

update_system_caches() {
	if command -v update-mime-database >/dev/null 2>&1; then
		update-mime-database /usr/local/share/mime >/dev/null 2>&1
	fi
	if command -v update-desktop-database >/dev/null 2>&1; then
		update-desktop-database -q >/dev/null 2>&1
	fi
	return 0
}

rm -f /usr/bin/veracryfox || removal_failed
rm -f /usr/local/share/applications/veracryfox.desktop || removal_failed
rm -f /usr/local/share/pixmaps/veracryfox.xpm || removal_failed
rm -f /usr/local/share/mime/packages/veracryfox.xml || removal_failed
rm -fr /usr/share/veracryfox || removal_failed
rm -fr /usr/share/doc/veracryfox || removal_failed
rm -f /usr/local/share/icons/hicolor/scalable/apps/veracryfox.svg || removal_failed
rm -f /usr/local/share/icons/hicolor/symbolic/apps/veracryfox-symbolic.svg || removal_failed
for res in 16 22 24 32 48 64 256 512 1024; do \
		rm -f /usr/local/share/icons/hicolor/${res}x${res}/apps/veracryfox.png || removal_failed ;\
done
gtk-update-icon-cache -q -t -f /usr/local/share/icons/hicolor >/dev/null 2>&1 || true

rm -f /usr/bin/veracryfox-uninstall.sh || removal_failed
update_system_caches

echo VeraCryFox uninstalled.
