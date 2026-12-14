### Solve
Filter in wireshark and find the `Acme-WiFi` SSID: `00:1a:1e:7c:55:74`

Generate wordlist:
```python
python3 -c "open('words.txt','w').write('\n'.join(f'Acme{i:06d}' for i in range(1000000)))"
```
Use aircrack-ng:
```shell
aircrack-ng -w words.txt -b 00:1a:1e:7c:55:74 -l found.txt '/tmp/capture-6-wpa2.pcap'
```

Decrypt in wireshark and read HTTP request.
