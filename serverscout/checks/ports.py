SHOULD_NOT_BE_OPEN = {
    5432: "PostgreSQL",
    3306: "MySQL",
    6379: "Redis",
    8123: "ClickHouse HTTP",
    8443: "ClickHouse HTTPS",
    9000: "ClickHouse native",
    9004: "ClickHouse MySQL protocol",
    9005: "ClickHouse PostgreSQL protocol",
    9009: "ClickHouse interserver HTTP",
    9440: "ClickHouse native TLS",
    27017: "MongoDB",
    5984: "CouchDB",
    2379: "etcd",
    2380: "etcd peer",
    8500: "Consul",
    9200: "Elasticsearch",
    9300: "Elasticsearch cluster",
    5601: "Kibana",
    8888: "Dev server",
    9090: "Prometheus",
    3000: "Grafana",
    9100: "Node Exporter",
    23: "Telnet",
    111: "RPC",
    2049: "NFS",
    5672: "RabbitMQ",
    15672: "RabbitMQ management",
    9092: "Kafka",
}


WILDCARD_HOSTS = {"*", "0.0.0.0", "::"}


def parse_listener(addr: str) -> tuple[str, int] | None:
    """Split an ss local address into (host, port), or None if it is malformed."""
    host, sep, port = addr.rpartition(":")
    if not sep:
        return None
    try:
        port_num = int(port)
    except ValueError:
        return None
    # ss prints [::]:22 (new) or :::22 (old); strip brackets and %iface suffix
    host = host.strip("[]").split("%", 1)[0]
    return host, port_num


class Ports:
    def __init__(self, conn):
        self.conn = conn

    def get_open_ports(self):
        output = self.conn.run("ss -tlnpu")
        tcp, udp = [], []
        for line in output.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 5:
                continue
            listener = parse_listener(parts[4])
            if listener is None:
                continue
            host, port = listener
            if host in WILDCARD_HOSTS:
                (tcp if "tcp" in parts[0] else udp).append(port)
        return sorted(set(tcp)), sorted(set(udp))

    def check_vulnerable_ports(self):
        tcp, udp = self.get_open_ports()
        vuln_tcp = {p: SHOULD_NOT_BE_OPEN[p] for p in tcp if p in SHOULD_NOT_BE_OPEN}
        vuln_udp = {p: SHOULD_NOT_BE_OPEN[p] for p in udp if p in SHOULD_NOT_BE_OPEN}

        findings = []
        for port, name in vuln_tcp.items():
            findings.append(("critical", f"TCP {port} ({name}) is exposed to the internet"))
        for port, name in vuln_udp.items():
            findings.append(("critical", f"UDP {port} ({name}) is exposed to the internet"))
        if not findings:
            findings.append(("ok", "No dangerous open ports detected"))
        return findings
