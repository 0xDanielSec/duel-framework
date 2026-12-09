"""
Build configs/artex/technique_map_review.csv: one row per EVTX-ATTACK-SAMPLES file at
the pinned ref, with a PROPOSED ATT&CK technique for researcher review.

Upstream ships no technique labels (folders and evtx_data.csv carry tactics only), so
every proposal below comes from the file name, checked against per-file metadata read
from the EVTX itself (computer, first timestamp, channels, EventIDs). Proposals are
not ground truth. Rows with confidence "low" or no technique are excluded by default
(engine/episodes/technique_map.py).

PowerShell:
    python scripts\\build_technique_review.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

DATA = ROOT / "data" / "public_evtx" / "evtx-attack-samples"
OUT = ROOT / "configs" / "artex" / "technique_map_review.csv"
COLUMNS = ["file", "sha256", "proposed_technique", "evidence", "confidence", "capture_day",
           "computer", "folder", "channels", "event_ids", "records", "duplicate_of"]

# (file-name token, technique, confidence, note). First matching token wins.
# high   = the token names the technique or a tool that implements only it;
# medium = the token names a tool or behaviour usually but not only used for it;
# low    = guess, or the sample mainly shows another technique.
RULES: list[tuple[str, str, str, str]] = [
    # T1003.001 LSASS memory
    ("CA_hashdump_4663_4656_lsass_access", "T1003.001", "high", "lsass access"),
    ("LsassSilentProcessExit", "T1003.001", "high", "lsass dump via SilentProcessExit"),
    ("Powershell_4104_MiniDumpWriteDump_Lsass", "T1003.001", "high", "MiniDumpWriteDump on lsass"),
    ("sysmon_10_11_lsass_memdump", "T1003.001", "high", "lsass memdump"),
    ("sysmon_10_lsass_mimikatz_sekurlsa", "T1003.001", "high", "mimikatz sekurlsa on lsass"),
    ("RtlCreateProcessReflection", "T1003.001", "high", "lsass reflection dump"),
    ("sysmon_rdrleakdiag_lsass_dump", "T1003.001", "high", "rdrleakdiag lsass dump"),
    ("sysmon_10_11_outlfank_dumpert", "T1003.001", "medium", "Dumpert / memdump (lsass not named)"),
    ("sysmon_10_1_memdump_comsvcs", "T1003.001", "medium", "comsvcs MiniDump (target not named)"),
    ("sysmon_3_10_Invoke-Mimikatz", "T1003.001", "medium", "Invoke-Mimikatz with process access"),
    ("tutto_malseclogon", "T1003.001", "medium", "MalSecLogon lsass dumper"),
    ("ppl_bypass_ppldump", "T1003.001", "medium", "PPLdump (PPL bypass to dump lsass)"),
    ("DE_BYOV_Zam64_CA_Memdump", "T1003.001", "medium", "BYOV driver then memdump"),
    ("CA_sysmon_hashdump_cmd_meterpreter", "T1003.001", "low", "meterpreter hashdump (SAM or lsass)"),
    ("CA_DCSync_4662", "T1003.006", "high", "DCSync"),
    # T1548.002 UAC bypass
    ("Sysmon_UACME_", "T1548.002", "high", "UACME (UAC bypass tool)"),
    ("Sysmon_uacme_", "T1548.002", "high", "UACME (UAC bypass tool)"),
    ("UACME_59_Sysmon", "T1548.002", "high", "UACME (UAC bypass tool)"),
    ("UACME_61_Changepk", "T1548.002", "high", "UACME (UAC bypass tool)"),
    ("UACBypass", "T1548.002", "high", "UAC bypass"),
    ("uacbypass", "T1548.002", "high", "UAC bypass"),
    ("BypassUAC", "T1548.002", "high", "UAC bypass"),
    ("EventVwrBypass", "T1548.002", "high", "eventvwr UAC bypass"),
    ("SDCLTBypass", "T1548.002", "high", "sdclt UAC bypass"),
    ("UACBypass_AppPath_Control", "T1548.002", "high", "App Paths UAC bypass"),
    ("sysmon_1_7_11_migwiz", "T1548.002", "medium", "migwiz DLL hijack (UAC bypass, not named)"),
    ("Invoke_TokenDuplication_UAC_Bypass", "T1548.002", "low", "token duplication; single 4624"),
    # T1218.x signed binary proxy execution
    ("rundll32_openurl_FileProtocolHandler", "T1218.011", "high", "rundll32 lolbin"),
    ("rundll32_shdocvw_openurl", "T1218.011", "high", "rundll32 lolbin"),
    ("rundll32_zipfldr_RouteTheCall", "T1218.011", "high", "rundll32 lolbin"),
    ("rundll32_advpack_RegisterOCX", "T1218.011", "high", "rundll32 lolbin"),
    ("rundll32_pcwutl_LaunchApplication", "T1218.011", "high", "rundll32 lolbin"),
    ("sysmon_lolbas_rundll32_zipfldr", "T1218.011", "high", "rundll32 lolbin"),
    ("sysmon_1_11_rundll32_cpl_ostap", "T1218.011", "medium", "rundll32 loading a .cpl"),
    ("exec_sysmon_lobin_regsvr32_sct", "T1218.010", "high", "regsvr32 scriptlet"),
    ("lolbin_renamed_regsvr32_scrobj", "T1218.010", "high", "renamed regsvr32 scrobj"),
    ("sysmon_mshta_sharpshooter", "T1218.005", "high", "mshta"),
    ("maldoc_mshta_via_shellbrowserwind", "T1218.005", "high", "mshta"),
    ("LM_DCOM_MSHTA_LethalHTA", "T1218.005", "medium", "LethalHTA: DCOM-launched mshta"),
    ("exec_persist_rundll32_mshta_scheduledtask", "T1218.005", "medium", "rundll32 + mshta + schtask mix"),
    ("exec_msxsl_xsl", "T1220", "high", "msxsl XSL"),
    ("exec_wmic_xsl_internet", "T1220", "high", "wmic XSL"),
    # T1197 BITS
    ("windows_bits_4_59_60", "T1197", "high", "BITS client events"),
    ("persist_bitsadmin_Microsoft", "T1197", "high", "bitsadmin"),
    ("sysmon_1_persist_bitsjob_SetNotifyCmdLine", "T1197", "high", "BITS job SetNotifyCmdLine"),
    ("bits_openvpn", "T1197", "medium", "BITS transfer (purpose unclear)"),
    # Persistence
    ("sysmon_20_21_1_CommandLineEventConsumer", "T1546.003", "high", "WMI CommandLineEventConsumer"),
    ("wmighost_sysmon_20_21_1", "T1546.003", "high", "WMI event subscription (Sysmon 20/21)"),
    ("persistence_accessibility_features_osk", "T1546.008", "high", "osk accessibility feature"),
    ("evasion_persis_hidden_run_keyvalue", "T1547.001", "high", "Run key value"),
    ("UserShellStartup_Folder_Changed", "T1547.001", "high", "startup folder changed"),
    ("lateral_movement_startup_3_11", "T1547.001", "medium", "file dropped into startup over network"),
    ("LM_tsclient_startup_folder", "T1547.001", "medium", "startup folder via tsclient"),
    ("temp_scheduled_task_4698_4699", "T1053.005", "high", "scheduled task created/deleted"),
    ("LM_ScheduledTask_ATSVC_target_host", "T1053.005", "high", "remote task via ATSVC"),
    ("remote task update 4624 4702", "T1053.005", "high", "remote task update"),
    ("sysmon_1_11_exec_as_system_via_schedtask", "T1053.005", "high", "schtask as SYSTEM"),
    ("LM_sysmon_remote_task_src_powershell", "T1053.005", "medium", "remote task, source side"),
    ("rundll32_cmd_schtask", "T1053.005", "medium", "malware: rundll32 + schtask"),
    ("SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698", "T1053.005", "low",
     "task created as a privesc step"),
    # Execution / lateral movement
    ("LM_Remote_Service02_7045", "T1569.002", "high", "service installed (7045)"),
    ("LM_sysmon_psexec_smb_meterpreter", "T1569.002", "high", "psexec"),
    ("DE_renamed_psexec_service_sysmon_17_18", "T1569.002", "high", "renamed psexec service pipes"),
    ("LM_renamed_psexecsvc_5145", "T1569.002", "medium", "psexesvc share access only (5145)"),
    ("LM_REMCOM_5145_TargetHost", "T1569.002", "medium", "RemCom share access only (5145)"),
    ("sysmon_privesc_psexec_dwell", "T1569.002", "medium", "psexec used for privesc"),
    ("System_7045_namedpipe_privesc", "T1569.002", "medium", "service install for named-pipe privesc"),
    ("LM_WMI_4624_4688_TargetHost", "T1047", "high", "WMI exec target"),
    ("LM_WMIC_4648_rpcss", "T1047", "high", "wmic remote"),
    ("LM_wmiexec_impacket_sysmon_whoami", "T1047", "high", "impacket wmiexec"),
    ("LM_wmi_PoisonHandler", "T1047", "medium", "WMI-based lateral movement tool"),
    ("wmi_remote_registry_sysmon", "T1047", "medium", "WMI remote registry"),
    ("LM_winrm_exec_sysmon_1_winrshost", "T1021.006", "high", "winrs"),
    ("LM_winrm_target_wrmlogs_91", "T1021.006", "high", "WinRM shell started"),
    ("LM_PowershellRemoting_sysmon_1_wsmprovhost", "T1021.006", "high", "PowerShell remoting"),
    ("RemotePowerShell_MS_Windows-Remote_Management", "T1021.006", "high", "WinRM events"),
    ("LM_impacket_docmexec_mmc", "T1021.003", "high", "impacket dcomexec MMC20"),
    ("LM_sysmon_3_DCOM_ShellBrowserWindow", "T1021.003", "high", "DCOM ShellBrowserWindow"),
    ("LM_dcom_shwnd_shbrwnd_mmc20", "T1021.003", "medium", "failed DCOM traces only"),
    ("LM_sysmon_1_12_13_3_tsclient_SharpRdp", "T1021.001", "high", "SharpRDP"),
    ("LM_sysmon_3_12_13_1_SharpRDP", "T1021.001", "high", "SharpRDP"),
    ("sharprdp_sysmon_7_mstscax", "T1021.001", "high", "SharpRDP"),
    ("dfir_rdpsharp_target_RdpCoreTs", "T1021.001", "medium", "RDP target-side RdpCoreTS"),
    ("DFIR_RDP_Client_TimeZone", "T1021.001", "low", "forensic RDP artefact, not a procedure"),
    ("DE_RDP_Tunnel_5156", "T1572", "high", "RDP tunnelling"),
    ("DE_RDP_Tunneling_4624", "T1572", "high", "RDP tunnelling"),
    ("DE_RDP_Tunneling_TerminalServices", "T1572", "high", "RDP tunnelling"),
    ("DE_sysmon-3-rdp-tun", "T1572", "high", "RDP tunnelling"),
    ("tunna_iis_rdp_smb_tunneling", "T1572", "medium", "Tunna HTTP tunnel"),
    # Privilege escalation / defense evasion
    ("meterpreter_getsystem_NamedPipeImpersonation", "T1134.001", "high", "named-pipe impersonation"),
    ("JuicyPotato", "T1134.001", "medium", "potato (SeImpersonate abuse)"),
    ("EfsPotato", "T1134.001", "medium", "potato (SeImpersonate abuse)"),
    ("PrivEsc_Imperson_NetSvc_to_Sys_Decoder", "T1134.001", "medium", "impersonation to SYSTEM"),
    ("privesc_roguepotato", "T1134.001", "medium", "potato (SeImpersonate abuse)"),
    ("privesc_rotten_potato", "T1134.001", "medium", "potato (SeImpersonate abuse)"),
    ("privesc_seimpersonate_tosys_spoolsv", "T1134.001", "medium", "SeImpersonate to SYSTEM"),
    ("RogueWinRM", "T1134.001", "medium", "SeImpersonate abuse via fake WinRM"),
    ("de_unmanagedpowershell_psinject", "T1055", "high", "PSInject"),
    ("evasion_codeinj_odzhan_conhost", "T1055", "high", "code injection"),
    ("evasion_codeinj_odzhan_spoolsv", "T1055", "high", "code injection"),
    ("Sysmon_meterpreter_ReflectivePEInjection", "T1055", "high", "reflective PE injection"),
    ("meterpreter_migrate_to_explorer", "T1055", "medium", "meterpreter migrate"),
    ("rundll32_hollowing_wermgr", "T1055", "medium", "process hollowing (T1055.012) in malware mix"),
    ("sideloading_wwlib", "T1574.002", "high", "DLL side-loading"),
    ("apt10_jjs_sideloading", "T1574.002", "high", "DLL side-loading"),
    ("sideloading_injection_persistence_run_key", "T1574.002", "medium", "side-loading in malware mix"),
    ("sideloading_uacbypass_rundll32", "T1574.002", "medium", "side-loading in malware mix"),
    ("DE_timestomp_and_dll_sideloading", "T1574.002", "medium", "side-loading + timestomp mix"),
    ("DE_EventLog_Service_Crashed", "T1562.002", "medium", "event log service crash"),
    ("DE_remote_eventlog_svc_crash", "T1562.002", "medium", "remote event log service crash"),
    ("DE_WinEventLogSvc_Crash_System_7036", "T1562.002", "medium", "event log service stopped (7036)"),
    ("de_PsScriptBlockLogging_disabled", "T1562.002", "medium", "script block logging disabled"),
    ("DE_Powershell_CLM_Disabled", "T1562.001", "medium", "PowerShell CLM disabled"),
    ("DE_UAC_Disabled_Sysmon", "T1562.001", "medium", "UAC disabled via registry"),
    ("de_powershell_execpolicy_changed", "T1562.001", "low", "execution policy changed"),
    ("DE_104_system_log_cleared", "T1070.001", "high", "System log cleared"),
    ("DE_1102_security_log_cleared", "T1070.001", "high", "Security log cleared"),
    # Discovery
    ("4799_remote_local_groups_enumeration", "T1069.001", "high", "local group enumeration (4799)"),
    ("discovery_local_user_or_group_windows_security_4799_4798", "T1069.001", "high",
     "local user/group enumeration (4798/4799)"),
]


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def metadata(p: Path) -> dict:
    import Evtx.Evtx as evtx
    from engine.episodes.evtx_json_adapter import xml_record_to_flat
    with evtx.Evtx(str(p)) as log:
        recs = [xml_record_to_flat(r.xml()) for r in log.records()]
    ts = sorted(r.get("TimeCreated") or "" for r in recs if r.get("TimeCreated"))
    return {
        "records": len(recs),
        "capture_day": ts[0][:10] if ts else "",
        "computer": ";".join(sorted({r.get("Computer", "") for r in recs})),
        "channels": ";".join(f"{c}:{n}" for c, n in Counter(r.get("Channel", "") for r in recs).most_common()),
        "event_ids": ";".join(f"{e}:{n}" for e, n in Counter(str(r.get("EventID")) for r in recs).most_common()),
    }


def propose(rel: str) -> tuple[str, str, str]:
    name = rel.rsplit("/", 1)[-1]
    for token, tech, conf, note in RULES:
        if token in name:
            return tech, f"file name token '{token}': {note}", conf
    return "", "no technique-level token in file name; tactic folder only", "low"


def build(data: Path = DATA) -> list[dict]:
    rows, seen = [], {}
    for p in sorted(data.rglob("*.evtx")):
        rel = p.relative_to(data).as_posix()
        h = sha256(p)
        tech, evidence, conf = propose(rel)
        folder = rel.split("/", 1)[0] if "/" in rel else "(root)"
        md = metadata(p)
        evidence += f"; folder '{folder}'; EventIDs {md['event_ids'].split(';')[0].split(':')[0]}..."
        rows.append({"file": rel, "sha256": h, "proposed_technique": tech, "evidence": evidence,
                     "confidence": conf, "folder": folder, "duplicate_of": seen.get(h, ""), **md})
        seen.setdefault(h, rel)
    return rows


def main() -> int:
    rows = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=COLUMNS)
        w.writeheader()
        w.writerows(rows)
    c = Counter((r["confidence"], bool(r["proposed_technique"])) for r in rows)
    print(f"Wrote {OUT} ({len(rows)} rows): {json.dumps({f'{k[0]}/{k[1]}': v for k, v in c.items()})}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
