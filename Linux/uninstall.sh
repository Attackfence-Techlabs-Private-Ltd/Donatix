#!/bin/bash

#==========================================================================#
# Removes what installPackages.sh set up: the services, the scripts under  #
# /opt/attackfence/Donatix and the attackfence user.                       #
# /opt/attackfence is shared with other AttackFence products (ndr, gui,     #
# ...) and must never be removed as a whole.                               #
#==========================================================================#
baseDir="/opt/attackfence"
installDir="${baseDir}/Donatix"
services="atf_tshark_query atf_dga_evaluation atf_ti_verdict atf_dns_data_insertion atf_beaconing_hosts"

# Ensure the user executing this script is root #
if [ $(id --user) -ne 0 ]; then
  echo "AttackFence>> Error: this script must be run as root. Exiting now ..."
  exit 1
fi

read -p "AttackFence>> Delete the captured DNS data as well? [y/N] " deleteData

# stop and remove services
for service in ${services}; do
    systemctl disable --now ${service}.service &> /dev/null
    rm -f /etc/systemd/system/${service}.service
done
systemctl daemon-reload
echo "AttackFence>> Services removed"

# remove the scripts, keep the database unless asked to delete it
if [[ "${deleteData}" =~ ^[Yy]([Ee][Ss])?$ ]]; then
    rm -rf "${installDir}"
    echo "AttackFence>> ${installDir} removed, including the captured data"
else
    find "${installDir}" -type f ! -name 'networkdata.db*' -delete 2> /dev/null
    find "${installDir}" -type d -empty -delete 2> /dev/null
    echo "AttackFence>> Scripts removed, captured data kept in ${installDir}/Linux/scripts/src"
fi

# Nothing outside ${installDir} is removed: not ${baseDir}, not the other
# products in it, not the attackfence home directory.
# The attackfence user is shared with the other AttackFence products, so it is
# removed (without its home) only when nothing else is installed in ${baseDir}.
if id attackfence &> /dev/null; then
    if [ -n "$(find "${baseDir}" -mindepth 1 -maxdepth 1 ! -name Donatix 2> /dev/null)" ]; then
        echo "AttackFence>> User attackfence kept: other AttackFence products are installed in ${baseDir}"
    else
        deluser attackfence &> /dev/null
        echo "AttackFence>> User attackfence removed (home directory kept)"
    fi
fi

echo "AttackFence>> Attackfence Donatix Uninstalled"
echo "AttackFence>> tshark, sqlite3, expect, pip3 and the python3 aiohttp and matplotlib packages were left installed"
