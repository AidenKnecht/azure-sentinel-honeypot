# azure-sentinel-honeypot
Live cloud honeypot deployed in Azure with Microsoft Sentinel SIEM and real-time global attack map

# Azure Cloud Honeypot & Live Attack Map

A live cybersecurity project deploying an intentionally exposed Windows Server VM in Azure as a honeypot, ingesting real-time brute force attack data into Microsoft Sentinel, and visualizing global attacker origins on an interactive map dashboard using KQL geolocation enrichment.

---

## Attack Map

![Attack Map](attack-map.png)

---

## Attack Volume by Country

![Bar Chart](bar-chart.png)

---

## Overview

Within 24 hours of deployment, the honeypot captured **3,500+ failed RDP login attempts** from **7 countries** — with a single IP from Indonesia making over **3,100 attempts alone**.

| Country | Attacks |
|---|---|
| Indonesia | 3,106 |
| Egypt | 303 |
| Romania | 55 |
| Saudi Arabia | 31 |
| South Korea | 6 |
| France | 1 |
| Russia | 1 |

---

## Tech Stack

- **Cloud:** Microsoft Azure (Azure for Students)
- **SIEM:** Microsoft Sentinel
- **Log Ingestion:** Azure Monitor Agent (AMA) + Log Analytics Workspace
- **Query Language:** KQL (Kusto Query Language)
- **OS:** Windows Server 2025 Datacenter Gen2
- **Geolocation:** `geo_info_from_ip_address()` — built-in KQL function

---

## Architecture

```
Windows Server VM (honeypot-vm)
  → NSG: All inbound traffic allowed
  → Windows Firewall: Disabled
  → Azure Monitor Agent
      → Log Analytics Workspace (honeypot-law)
          → Microsoft Sentinel
              → KQL Geolocation Enrichment
                  → Sentinel Workbook Attack Map
```

---

## How It Works

1. **VM Deployed** — Windows Server 2025 VM spun up in Azure with all inbound NSG rules open and Windows Firewall disabled, exposing RDP (port 3389) to the public internet
2. **Logs Ingested** — Azure Monitor Agent installed via Data Collection Rule, streaming Windows Security Events (Event ID 4625 — failed logons) into Log Analytics Workspace
3. **Geolocation Enriched** — KQL query enriches each attacker IP with country, city, latitude, and longitude using the built-in `geo_info_from_ip_address()` function
4. **Map Visualized** — Sentinel Workbook renders a live world map with attack bubbles sized by volume, plus a ranked bar chart by country

---

## KQL Queries

### Attack Map
```kql
SecurityEvent
| where EventID == 4625
| where isnotempty(IpAddress)
| extend geoInfo = geo_info_from_ip_address(IpAddress)
| extend Country = tostring(geoInfo.country)
| extend Latitude = todouble(geoInfo.latitude)
| extend Longitude = todouble(geoInfo.longitude)
| extend City = tostring(geoInfo.city)
| summarize AttackCount = count() by Country, City, Latitude, Longitude, IpAddress
```

### Top Attackers by Country
```kql
SecurityEvent
| where EventID == 4625
| where isnotempty(IpAddress)
| extend Country = tostring(geo_info_from_ip_address(IpAddress).country)
| where isnotempty(Country)
| summarize Attacks = count() by IpAddress, Country
| sort by Attacks desc
```

### Bar Chart by Country
```kql
SecurityEvent
| where EventID == 4625
| where isnotempty(IpAddress)
| extend Country = tostring(geo_info_from_ip_address(IpAddress).country)
| where isnotempty(Country)
| summarize Attacks = count() by Country
| sort by Attacks desc
| render barchart
```

### Successful External Logons (Breach Detection)
```kql
SecurityEvent
| where EventID == 4624
| where LogonType in (3, 10)
| where IpAddress != "-"
| where IpAddress !startswith "10."
| where IpAddress !startswith "172."
| where IpAddress !startswith "192.168."
| where IpAddress != "127.0.0.1"
| where Account !contains "SYSTEM"
| where Account !contains "LOCAL SERVICE"
| where Account !contains "NETWORK SERVICE"
| where Account !contains "$"
| where Account != "NT AUTHORITY\\ANONYMOUS LOGON"
| project TimeGenerated, Account, IpAddress, LogonType, Computer
| order by TimeGenerated desc
```

---

## KQL Results

![KQL Results](kql-results.png)

---

## Key Takeaways

- A publicly exposed Windows VM receives automated brute force attacks within minutes of deployment
- Indonesia was the dominant attack origin, with a single IP responsible for 3,106 of 3,500+ total attempts
- The `geo_info_from_ip_address()` KQL function enables real-time IP enrichment without external APIs or middleware
- Microsoft Sentinel Workbooks provide a low-friction path from raw log data to actionable visual intelligence

---

## Tools & Services Used

| Tool | Purpose |
|---|---|
| Microsoft Azure | Cloud infrastructure |
| Microsoft Sentinel | SIEM and Workbook dashboard |
| Log Analytics Workspace | Log storage and querying |
| Azure Monitor Agent (AMA) | Log collection from VM |
| KQL | Data querying and geolocation enrichment |
| Windows Server 2025 | Honeypot OS |
