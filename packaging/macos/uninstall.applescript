set helper to "/Library/PrivilegedHelperTools/com.dexgram.VPN/"
set cli to quoted form of "/Applications/DexGram VPN.app/Contents/MacOS/dexgram-vpn"
try
    display dialog "Disconnect and remove DexGram VPN, your saved accounts and this installation’s settings?" buttons {"Cancel", "Uninstall"} default button "Cancel" cancel button "Cancel" with icon caution
on error number -128
    return
end try
try
    set owner to do shell script ("/bin/cat " & helper & "owner")
    if owner is not (do shell script "/usr/bin/id -u") then error "Use the account that installed DexGram VPN."
    do shell script (helper & "remove check") with administrator privileges
    do shell script (cli & " disconnect")
    do shell script (cli & " --uninstall")
    do shell script (helper & "remove uninstall") with administrator privileges
    display alert "DexGram VPN removed"
on error
    display alert "DexGram VPN removal incomplete" message "Check the credential store, service and installed files. Retry removal before deleting the application." as critical
end try
