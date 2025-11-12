#!/usr/bin/python3
# -*- coding: utf-8 -*-

import requests
import pymisp
import json
requests.packages.urllib3.disable_warnings()

#pull url can be changed to whatever iocs you pulling
url_pull = 'https://api.qainar.kz/v1/threat/ioc-cyber'
headers_pull = {'Authorization': 'Basic <Base64 coded credentials>', 'X-Time-Zone': 'Asia/Almaty', 'Accept': 'application/json'}
data_pull = {"request":{}}
url_push = 'https://qradar.homecredit.kz/api/reference_data/sets/bulk_load/<Reference Set name>'
headers_push = {'SEC': '<SEC Token>', 'Content-Type': 'application/json', 'Version': '9.0', 'Accept': 'application/json'}
clientCrt = "/root/asoi/api.crt"
clientKey = "/root/asoi/api.key"

# Pull the list of attributes from ASOI
r = requests.get(url_pull, cert=(clientCrt, clientKey), headers=headers_pull, json=data_pull, verify=False)
r.raise_for_status() #Raise exception on HTTP errors

print("Pull from ASOI complete...extracting IOCs from JSON...")

j1 = r.json()
j2 = j1['result']

iocs = []
clean_iocs = []

for data in j2:
	dataValue = data["value"]
	if data["type"] == 'sha1':
		iocs.append(dataValue)

#Convert to JSON format
json.dumps(iocs)
number_of_IOCs = str(len(iocs))

print("IOCs extracted from JSON...pushing to QRadar...")

#Push list to QRadar
p = requests.post(url_push, headers=headers_push, json=iocs, verify=False)
p.raise_for_status() #Raise exception on HTTP errors
print('Push complete, pushed ' + number_of_IOCs + ' IOCs to QRadar!')
