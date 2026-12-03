/*
  SandScope custom YARA rules (Person 3).
  These cover VM files, drivers, registry paths and MAC prefixes (Part 7 of the team guide).
  They are written from the technique descriptions, not copied from the simulators.
  They deliberately do NOT match API names such as IsDebuggerPresent: every program's import
  table contains those names as text, so a rule on them would flag normal programs.
  The "indicator" line in meta tells static_analyze.py which SandScope indicator a match means.
*/

rule SandScope_VBox_Guest_Drivers
{
    meta:
        indicator = "VM_REGISTRY_CHECK"
        description = "Names of VirtualBox Guest Additions driver files"
    strings:
        $a = "VBoxMouse.sys" ascii wide nocase
        $b = "VBoxGuest.sys" ascii wide nocase
        $c = "VBoxSF.sys" ascii wide nocase
        $d = "VBoxVideo.sys" ascii wide nocase
    condition:
        any of them
}

rule SandScope_VMware_Drivers
{
    meta:
        indicator = "VM_REGISTRY_CHECK"
        description = "Names of VMware Tools driver files"
    strings:
        $a = "vmmouse.sys" ascii wide nocase
        $b = "vmhgfs.sys" ascii wide nocase
        $c = "vm3dmp.sys" ascii wide nocase
    condition:
        any of them
}

rule SandScope_VM_Registry_Paths
{
    meta:
        indicator = "VM_REGISTRY_CHECK"
        description = "Registry paths and names that exist only inside a VM"
    strings:
        $a = "VirtualBox Guest Additions" ascii wide nocase
        $b = "ACPI\\DSDT\\VBOX__" ascii wide nocase
        $c = "VMware Tools" ascii wide nocase
        $d = "SOFTWARE\\Oracle\\VirtualBox" ascii wide nocase
    condition:
        any of them
}

rule SandScope_VM_MAC_Prefixes
{
    meta:
        indicator = "VM_MAC_CHECK"
        description = "Network card address prefixes used by VirtualBox and VMware"
    strings:
        $v1 = "08:00:27" ascii wide
        $v2 = "00:05:69" ascii wide nocase
        $v3 = "00:0C:29" ascii wide nocase
        $v4 = "00:1C:14" ascii wide nocase
        $v5 = "00:50:56" ascii wide nocase
        $d1 = "08-00-27" ascii wide
        $d2 = "00-0C-29" ascii wide nocase
        $d3 = "00-50-56" ascii wide nocase
    condition:
        any of them
}
