from attackcti import attack_client

client = attack_client()
enterprise = client.get_enterprise()

print("Enterprise object keys:", enterprise.keys())
print("Number of objects:", len(enterprise.get("objects", [])))
