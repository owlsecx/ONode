from __future__ import annotations

from typing import Dict

# ═══════════════════════════════════════════════════════════════
# TOP PORTS TABLE
# ═══════════════════════════════════════════════════════════════


TOP_PORTS: Dict[int, str] = {
    20:"FTP-Data",  21:"FTP",       22:"SSH",         23:"Telnet",
    25:"SMTP",      53:"DNS",       67:"DHCP",        69:"TFTP",
    80:"HTTP",      88:"Kerberos",  110:"POP3",       111:"RPC",
    119:"NNTP",     123:"NTP",      135:"MSRPC",      137:"NetBIOS-NS",
    138:"NetBIOS",  139:"NetBIOS",  143:"IMAP",       161:"SNMP",
    389:"LDAP",     443:"HTTPS",    445:"SMB",        465:"SMTPS",
    514:"Syslog",   587:"SMTP-Sub", 631:"IPP",        636:"LDAPS",
    873:"rsync",    993:"IMAPS",    995:"POP3S",      1080:"SOCKS",
    1194:"OpenVPN", 1433:"MSSQL",   1521:"Oracle",    1723:"PPTP",
    1883:"MQTT",    2049:"NFS",     2181:"ZooKeeper", 2375:"Docker",
    2376:"DockerTLS",3000:"Dev",    3306:"MySQL",     3389:"RDP",
    4369:"EPMD",    4443:"HTTPS-Alt",5000:"Dev",      5432:"PostgreSQL",
    5601:"Kibana",  5672:"AMQP",    5900:"VNC",       5984:"CouchDB",
    6379:"Redis",   6443:"K8s-API", 7001:"WebLogic",  7077:"Spark",
    8000:"HTTP-Alt",8008:"HTTP-Alt",8080:"HTTP-Proxy",8443:"HTTPS-Alt",
    8888:"Jupyter", 9000:"PHP-FPM", 9092:"Kafka",     9200:"Elasticsearch",
    9300:"ES-Trans",11211:"Memcached",15672:"RabbitMQ",27017:"MongoDB",
    27018:"MongoDB",28017:"MongoDB-Web",50070:"HDFS",
}
