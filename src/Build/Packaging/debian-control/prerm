#!/bin/sh
V="$(mount | grep veracryfox_aux_mnt)"
if [ ! -z "$V" ]
then
	echo "Error: All VeraCryFox volumes must be unmounted first." >&2
	exit 1
else
	exit 0
fi 