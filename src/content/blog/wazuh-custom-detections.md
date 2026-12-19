---
title: "Teaching Wazuh to Read Cisco Logs: Custom Decoders, Rules and a Trusted IP List"
description: How I built custom Wazuh detections for failed logins, brute force, SSH access from untrusted IPs and port-security violations on Cisco IOS and EXOS switches.
date: 2026-12-07
tags: [Detection Engineering, Wazuh, Cisco]
cover: /icons/logo.webp
coverAlt: Wazuh logo
ogImage: /images/og/wazuh-custom-detections.png
---

Point your network switches at Wazuh and you'll get syslog flowing in almost immediately. Getting useful alerts out of it is a different story. A failed login on a core switch can land as a generic event, or not get decoded at all, and you won't find out until you go looking for it.

So I wrote my own decoders, rules and a CDB list to cover the Cisco IOS events I actually care about. As of 11/24/2026 they handle three Cisco threat classes: login failures, port security violations and ACL events. Along the way I also picked up a failed serial (console) login from our EXOS switches, since not every login failure in our logs comes from Cisco gear.

**In this post**

1. [How the pieces fit together](#how-the-pieces-fit-together)
2. [Creating a custom trusted IP list](#creating-a-custom-trusted-ip-list)
3. [Turning off the built-in Cisco decoder and rules](#turning-off-the-built-in-cisco-decoder-and-rules)
4. [Failed logins on Cisco IOS](#failed-logins-on-cisco-ios)
5. [SSH access through Cisco ACLs](#ssh-access-through-cisco-acls)
6. [Port security violations](#port-security-violations)
7. [Failed logins on the serial console](#failed-logins-on-the-serial-console)
8. [Where everything lives](#where-everything-lives)
9. [Problems I hit along the way](#problems-i-hit-along-the-way)

Here's what I wanted the setup to do:

- Detect failed login attempts against network devices, and flag the ones that target the admin account.
- Catch brute-force attempts by correlating repeated failures.
- Tell trusted management access apart from everything else.
- Watch Cisco ACL permit events and port-security violations.
- Pull out normalized fields so the events can drive dashboard visualizations.

## How the pieces fit together

If you haven't written Wazuh rules before, the flow is simpler than it looks. A device sends a syslog line. A decoder reads that raw text and pulls out fields like the username and source IP. A base rule matches anything that decoder handled, and child rules narrow it down from there: "this was the admin account" or "this came from an IP we don't recognize." Correlation rules sit on top and watch for patterns over time.

In the rules file, I wrap each set of related rules in one `<group>` block instead of giving every rule its own `<group>` tag. Every rule inside the block inherits the block's group names, which is what you filter on later in the dashboard.

```text
Network Device
     |
     v
 Syslog
     |
     v
 Wazuh Decoder
     |
     v
 Base Rule
     |
     +--> Child Rules
     |
     +--> Correlation Rules
     |
     +--> Dashboard Visualizations
```


## Creating a custom trusted IP list

Several of the rules need to answer one question: is this connection coming from somewhere we expect? Only a handful of machines should ever be logging into switches, so we keep them in `trusted_ips`, a custom list we made for this setup. It isn't something Wazuh ships with.

Wazuh calls these **CDB** lists. Each one is a plain text file of `key:value` lines that rules can look things up in. Here the key is the IP address and the value is a note for humans about what the machine is.

Creating one takes a few steps.

1. Create the file in Wazuh's lists folder. The file name, with no extension, is the name you'll use to refer to the list:

   ```bash
   sudo nano /var/ossec/etc/lists/trusted_ips
   ```

2. Add one trusted machine per line, as `IP:description`:

   ```text
   10.10.2.3:Network Team Laptop
   10.40.2.3:Jump Server
   10.10.5.6:Admin Workstation
   10.10.10.10:Firewall
   ```

3. Make sure Wazuh can read it:

   ```bash
   sudo chown wazuh:wazuh /var/ossec/etc/lists/trusted_ips
   sudo chmod 660 /var/ossec/etc/lists/trusted_ips
   ```

4. Register the list in the `<ruleset>` section of `ossec.conf`. Wazuh ignores list files that aren't registered here:

   ```xml
   <ruleset>
       <list>etc/lists/trusted_ips</list>
   </ruleset>
   ```
   <small>/var/ossec/etc/ossec.conf</small>

5. Restart the manager to load the list:

   ```bash
   sudo systemctl restart wazuh-manager
   ```

Whenever you add or remove a trusted machine later, edit the file and restart the manager again. Rules check a field against the list with a `<list>` element, which you'll see in the ACL rules below.

## Turning off the built-in Cisco decoder and rules

Before any of the Cisco decoders below will match, you have to deal with the Cisco ruleset that ships with Wazuh. Its decoder claims Cisco IOS events first and only extracts `cisco.facility`, `cisco.severity` and `cisco.mnemonic`. My detections need fields like `dstuser`, `srcip`, `srcport`, `srcmac` and `dstport`, so with the built-in decoder in place my custom ones never ran.

For this project I excluded both built-in files in `ossec.conf`:

```xml
<ruleset>
    ...
    <decoder_exclude>ruleset/decoders/0065-cisco-ios_decoders.xml</decoder_exclude>
    <rule_exclude>ruleset/rules/0075-cisco-ios_rules.xml</rule_exclude>
    <list>etc/lists/trusted_ips</list>
</ruleset>
```
<small>/var/ossec/etc/ossec.conf</small>

This turns off every built-in Cisco IOS alert, not just the login ones, so I wouldn't do it blindly in production. If you rely on those rules, a safer route is to copy the built-in decoder and rules into `/var/ossec/etc/decoders/` and `/var/ossec/etc/rules/`, change only the parsing you need, and keep the rest of the vendor content. Either way, a copied file won't pick up Wazuh's updates, so compare it against the new built-in version after each upgrade.

## Failed logins on Cisco IOS

Failed logins are the obvious place to start. When someone fails to log in to an IOS device over SSH, the switch sends something like this:

```text
Oct 20 12:16:17.533: %SEC_LOGIN-4-LOGIN_FAILED: Login failed [user: lol] [Source: 10.10.10.10] [localport: 22] [Reason: Login Authentication Failed] at 12:16:17 UTC Tue Oct 20 2026
```

Everything useful is in there. You just need to pull it out.

### The decoder

This one lives in `cisco_login_decoders.xml`, a custom decoder file I created in `/var/ossec/etc/decoders/` rather than adding to `local_decoder.xml`.

```xml
<decoder name="cisco-login-direct">
    <prematch>SEC_LOGIN</prematch>

    <regex type="pcre2">%([A-Z_]+)-([0-9])-([A-Z_]+): Login failed \[user: ([^\]]+)\] \[Source: ([^\]]+)\]</regex>

    <order>cisco.facility,cisco.severity,cisco.mnemonic, user,srcip</order>
</decoder>
```

The `prematch` is a quick check so the decoder only bothers with lines containing `SEC_LOGIN`. The regex first splits the Cisco header (`%SEC_LOGIN-4-LOGIN_FAILED`) into facility, severity and mnemonic, which the built-in decoder used to provide and which are handy for dashboard filters. Then it captures whatever sits inside `[user: ...]` and `[Source: ...]`. Wazuh stores the `user` field as `dstuser`, so this is what you end up with:

```text
cisco.facility = SEC_LOGIN
cisco.severity = 4
cisco.mnemonic = LOGIN_FAILED
dstuser = lol
srcip = 10.10.10.10
```

### The rules

The base rule fires on anything the decoder handled. Level 6 is a moderate severity, since one failed login on its own isn't alarming:

```xml
<rule id="100200" level="6">
    <decoded_as>cisco-login-direct</decoded_as>

    <description>Cisco IOS: Failed login</description>
</rule>
```

A failed login for `admin` is more interesting, though. This child rule only runs when 100200 has already matched (`if_sid`), and it bumps the level to 12 when the username is `admin`:

```xml
<rule id="100201" level="12">
    <if_sid>100200</if_sid>

    <user>admin</user>

    <description>Cisco IOS failed admin login</description>
</rule>
```

One failed admin login might just be someone fat-fingering a password. Three in five minutes from the same address looks a lot more like a guessing attempt. That's what the correlation rule catches. It watches rule 100200, and when it matches 3 times (`frequency`) within 300 seconds (`timeframe`) from the same source IP (`same_srcip`), it raises a level 15 alert, the highest Wazuh has:

```xml
<rule id="100202" level="15" frequency="3" timeframe="300">

    <if_matched_sid>100200</if_matched_sid>

    <same_srcip />

    <description>Multiple failed admin logins from same source</description>
</rule>
```

In `local_rules.xml`, all three login rules sit inside a single group block:

```xml
<group name="syslog,cisco_ios,authentication_failed">
    <!-- rules 100200, 100201 and 100202 -->
</group>
```

## SSH access through Cisco ACLs

The next question is who's reaching the SSH port at all. If an ACL has logging enabled, IOS reports each hit:

```text
Nov 18 08:04:17: %SEC-6-IPACCESSLOGP: list SSH_Access permitted tcp 10.10.10.10(22440) -> 0.0.0.0(22)
```

That one line tells you the ACL name, whether traffic was permitted, the protocol, and both ends of the connection with their ports.

### The decoder

```xml
<decoder name="cisco-acl-access">
    <prematch>IPACCESSLOGP</prematch>

    <regex type="pcre2">%([A-Z_]+)-([0-9])-([A-Z_]+): list ([^ ]+) ([^ ]+) ([^ ]+) ([0-9.]+)\(([0-9]+)\) -> ([0-9.]+)\(([0-9]+)\)</regex>

    <order>cisco.facility,cisco.severity,cisco.mnemonic,extra_data,action,protocol,srcip,srcport,dstip,dstport</order>
</decoder>
```

Ten capture groups map to ten fields: the same Cisco header fields as the login decoder, then the ACL details. The ACL name goes into `extra_data`:

```text
cisco.facility = SEC
cisco.severity = 6
cisco.mnemonic = IPACCESSLOGP
extra_data = SSH_Access
action = permitted
protocol = tcp
srcip = 10.10.10.10
srcport = 22440
dstip = 0.0.0.0
dstport = 22
```

### The rules

These are layered the same way as the login rules. First, a base rule for any ACL event the decoder handled:

```xml
<rule id="100600" level="5">
    <decoded_as>cisco-acl-access</decoded_as>

    <description>Cisco ACL Event</description>
</rule>
```

Then a child that narrows it to the `SSH_Access` ACL:

```xml
<rule id="100601" level="5">
    <if_sid>100600</if_sid>

    <match>SSH_Access</match>

    <description>Cisco SSH Access Event</description>
</rule>
```

This is where the trusted IP list pays off. The two rules below split SSH access into "expected" and "not expected." If the source IP is not a key in `trusted_ips`, you get a level 12 alert. Keep the `<list>` element on one line, with the path directly between the tags; the lookup only works that way:

```xml
<rule id="100602" level="12">
    <if_sid>100601</if_sid>

    <list field="srcip" lookup="not_address_match_key">etc/lists/trusted_ips</list>

    <description>SSH access attempt from untrusted IP</description>
</rule>
```

If it is on the list, it's logged at level 3, so there's still a record but it won't stand out as an alert:

```xml
<rule id="100603" level="3">
    <if_sid>100601</if_sid>

    <list field="srcip" lookup="address_match_key">etc/lists/trusted_ips</list>

    <description>SSH access attempt from trusted IP</description>
</rule>
```

All four ACL rules share one group block:

```xml
<group name="syslog,cisco_ios,acl,security_event,network_access">
    <!-- rules 100600 to 100603 -->
</group>
```

## Port security violations

Port security lets a switch port accept only specific MAC addresses. When an unknown device plugs in, the switch logs a violation:

```text
*Mar  1 05:54:20.204: %PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address ffff.ffff.ffff on port FastEthernet1/1.
```

Like the other Cisco decoders, this one splits the message header into facility, severity and mnemonic, then grabs the offending MAC and the interface:

```xml
<decoder name="cisco-port-security">
    <prematch>PSECURE_VIOLATION</prematch>

    <regex type="pcre2">%([A-Z_]+)-([0-9])-([A-Z_]+): Security violation occurred, caused by MAC address ([0-9A-Fa-f.]+) on port ([A-Za-z0-9/]+)</regex>

    <order>cisco.facility,cisco.severity,cisco.mnemonic,srcmac,dstport</order>
</decoder>
```

The interface name ends up in `dstport`:

```text
cisco.facility: 'PORT_SECURITY'
cisco.mnemonic: 'PSECURE_VIOLATION'
cisco.severity: '2'
dstport: 'FastEthernet1/1'
srcmac: 'ffff.ffff.ffff'
```

A single rule is enough here. An unknown device on a secured port is worth a look every time, so it goes straight to level 10. It also carries a MITRE ATT&CK ID: T1200, Hardware Additions, which covers someone plugging an unauthorized device into the network. Wazuh shows the mapping on the alert and in its MITRE ATT&CK dashboard.

```xml
<group name="syslog,cisco_ios,port_security,network">

    <rule id="100700" level="10">
        <decoded_as>cisco-port-security</decoded_as>

        <description>Cisco Port Security Violation Detected</description>

        <mitre>
            <id>T1200</id>
        </mitre>
    </rule>

</group>
```

## Failed logins on the serial console

Not every login attempt comes over the network. Someone standing in front of a switch with a console cable can try passwords too, and our EXOS switches log that differently:

```text
11/24/2026 20:38:21.04 <Warn:AAA.authFail> Login failed due to invalid username/password for user admin through serial
```

This one only covers failed serial logins. The decoder just needs the username:

```xml
<decoder name="serial-aaa-auth-fail">
    <prematch>AAA.authFail</prematch>

    <regex type="pcre2">Login failed due to invalid username/password for user ([A-Za-z0-9._-]+)</regex>

    <order>dstuser</order>
</decoder>
```

```text
dstuser: 'admin'
```

The rule is a little different from the others. It didn't come from a cisco switch so it's displayed as Wazuh's built-in rule 2501 - a generic syslog authentication failure. It also requires that our decoder handled the event, that way it only fires for the serial case:

```xml
<group name="syslog,authentication_failed,serial_login">
    <rule id="100801" level="8">
        <if_sid>2501</if_sid>
        <decoded_as>serial-aaa-auth-fail</decoded_as>

        <description>Failed serial login</description>
    </rule>
</group>
```

## Where everything lives

If you're recreating this setup, these are the files I touched. `cisco_login_decoders.xml` and `trusted_ips` are files I created; the rest ship with Wazuh:

```text
/var/ossec/etc/decoders/local_decoder.xml
/var/ossec/etc/decoders/cisco_login_decoders.xml
/var/ossec/etc/rules/local_rules.xml
/var/ossec/etc/lists/trusted_ips
/var/ossec/etc/ossec.conf
```

## Problems I hit along the way

A few things tripped me up while building this. If you're doing something similar, these might save you some time.

### Correlation rules "don't work" in the dashboard tester

When I tested the brute-force rule with Ruleset Test in the Wazuh dashboard, it never seemed to fire, no matter how many times I fed it the log. The rule was fine. The dashboard tester just isn't a reliable way to check frequency rules. Use the command-line tool instead:

```bash
/var/ossec/bin/wazuh-logtest
```

Paste the same log line a few times in one session and you'll see the correlation rule trigger once the threshold is reached.

### Regexes that fail validation

A lot of my decoder regexes failed validation at first. Wazuh's default regex engine, OSRegex, only supports a limited subset of regular expression syntax, so patterns that work everywhere else get rejected. The fix is to switch the decoder to PCRE2 when you need full regex support:

```xml
<regex type="pcre2">
```

That's why every decoder in this post has `type="pcre2"` on its regex.

### Built-in Cisco decoders getting there first

My custom Cisco login decoders never matched, even though the regex was correct, because Wazuh's built-in Cisco decoder was claiming the events first. The fix is the exclusion covered in [Turning off the built-in Cisco decoder and rules](#turning-off-the-built-in-cisco-decoder-and-rules). If a custom decoder looks right but never fires, check whether a built-in one is matching the event first.

## Wrapping up

The pattern is the same for every device and every log type: decode the fields you care about, write a quiet base rule, then add child rules that raise the level only when something is actually unusual. A trusted IP list lets one ACL event split into "routine" and "worth a look," and a single frequency rule turns scattered failed logins into a brute-force alert. Because the decoders normalize the fields, the same events also feed the dashboard visualizations.
