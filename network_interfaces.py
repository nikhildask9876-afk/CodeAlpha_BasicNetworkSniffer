
from scapy.all import get_if_list, get_if_addr

print("IDENTIFYING ACTIVE NETWORK INTERFACES")
print("=====================================")

for interface in get_if_list():
    try:
        ip = get_if_addr(interface)

        if ip != "0.0.0.0":
            print(f"Interface: {interface}")
            print(f"IP Address: {ip}")
            print("-------------------------------------")

    except Exception:
        pass

