#!/bin/sh

rm -f \
	/usr/share/doc/veracryfox/HTML/en/Donation_Bank.html \
	/usr/share/doc/veracryfox/HTML/en/bank_30x30.png \
	/usr/share/doc/veracryfox/HTML/ru/Donation_Bank.html \
	/usr/share/doc/veracryfox/HTML/ru/bank_30x30.png \
	/usr/share/doc/veracryfox/HTML/zh-cn/Donation_Bank.html \
	/usr/share/doc/veracryfox/HTML/zh-cn/bank_30x30.png \
	/usr/share/icons/hicolor/symbolic/apps/veracryfox-symbolic.svg || true

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
	gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi

exit 0
