import csv
import json

input_file = 'top10milliondomains.csv'
output_file = 'top10k.json'

domains = []

with open(input_file, newline='', encoding='utf-8') as csvfile:
  reader = csv.DictReader(csvfile)
  for i, row in enumerate(reader):
    if i >= 10000:
      break
    domains.append(row['Domain'])

with open(output_file, 'w', encoding='utf-8') as jsonfile:
  json.dump(domains, jsonfile, indent=2)
