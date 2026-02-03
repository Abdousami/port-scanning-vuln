import socket
import nmap

def scan(ipadr,starting_port,ending_port):
    open_ports=[]
    port = starting_port
    while(port<=ending_port):
        s=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        s.settimeout(1)
        if(s.connect_ex((ipadr,port))==0):
            open_ports.append(port)
            try:
                banner=s.recv(1024).decode('utf-8',errors ='ignore')
                print(f"port :{port} is open , banner : {banner}\n")
            except :
                print(f"port :{port} is open , no banner \n")
        port+=1
        s.close()

    try:
        n = nmap.PortScanner()
        print(f"scanning for vulnerabilities for{ipadr}\n")
        print(n.scan(ipadr,arguments="-O -sV --script=vuln"))
    except:
        print("error while portscanning")

ipadr=input("enter ip adress to scan:")
starting_port=int(input("enter starting port:"))
ending_port=int(input("enter ending port:"))

scan(ipadr,starting_port,ending_port)