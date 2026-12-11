#!/bin/bash

if !([ -e "/usr/local/lib/libfuse.2.dylib" ])
then
	ln -s /usr/local/lib/libosxfuse.2.dylib /usr/local/lib/libfuse.2.dylib
fi

chmod -R go-w /Applications/VeraCryFox.app

# remove obsolete donation bank files from previous installs
rm -f \
    /Applications/VeraCryFox.app/Contents/Resources/doc/HTML/en/Donation_Bank.html \
    /Applications/VeraCryFox.app/Contents/Resources/doc/HTML/en/bank_30x30.png \
    /Applications/VeraCryFox.app/Contents/Resources/doc/HTML/ru/Donation_Bank.html \
    /Applications/VeraCryFox.app/Contents/Resources/doc/HTML/ru/bank_30x30.png \
    /Applications/VeraCryFox.app/Contents/Resources/doc/HTML/zh-cn/Donation_Bank.html \
    /Applications/VeraCryFox.app/Contents/Resources/doc/HTML/zh-cn/bank_30x30.png

# create simlink to VeraCryFox binary in /usr/local/bin
if !([ -e "/usr/local/bin/veracryfox" ])
then
    ln -s /Applications/VeraCryFox.app/Contents/MacOS/VeraCryFox /usr/local/bin/veracryfox
fi

exit 0
