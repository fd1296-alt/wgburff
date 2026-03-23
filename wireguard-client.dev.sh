#!/bin/bash
#programa para crear clientes de wireguard y agregar su nombre al dominio
#por carlos carrasquero fd1296@gmail.com
# se debe pasar el nombre del host como primer parametro para q sea agregato a /et/hosts

#funcion para sumar 1 a la ultima ip
nextip() {
    IP_HEX=$(printf '%.2X%.2X%.2X%.2X\n' $(echo $ultimaIP | sed -e 's/\./ /g'))
    NEXT_IP_HEX=$(printf %.8X $((0x$IP_HEX + 1)))
    NEXT_IP=$(printf '%d.%d.%d.%d\n' $(echo $NEXT_IP_HEX | sed -r 's/(..)/0x\1 /g'))
    echo "$NEXT_IP"
}

#busca la ultima ultima ip del archivo hosts
ultimaIP=$( tail -n1 /etc/hosts  | awk '{print $1}')

#suma una ip a la ultima ip del archivo hosts

for i in $(seq  1); do
    nuevaIP=$(nextip "$ultimaIP")
done
read -p "Introducir el nombre del nuevo host:"  nombreCliente
mysql -e 'select * from wireguarddb.Empresas'
read -p "Inrroducir el nombre de la Empresa:" nombreEmpresa

#genera las llaves de wireguard
DIRW="/opt/wgburff"
$DIRW/wg.sh 1> /dev/null 2> /dev/null
privateKey=$(cat $DIRW/privatekey)
publicKey=$(cat $DIRW/pubkey)

#log de las private keys
echo $nuevaIP $nombreCliente.burff $privateKey >> privateKey.log

#agrega el nuevo hosts al /etc/hosts
echo $nuevaIP $nombreCliente.burff >> /etc/hosts

#agrega el hosts al wireguard
echo "[peer]" >> /etc/wireguard/wg0.conf
echo "PublicKey = $publicKey"  >> /etc/wireguard/wg0.conf
echo "AllowedIPs = $nuevaIP/32"  >> /etc/wireguard/wg0.conf

#reinica los demonios
systemctl reload dnsmasq.service
systemctl reload wg-quick@wg0.service

# crea el cliente
echo "[Interface]" > $DIRW/cliente.conf
echo "PrivateKey = $privateKey" >> $DIRW/cliente.conf
echo "Address = $nuevaIP/22"  >> $DIRW/cliente.conf
echo ""  >> $DIRW/cliente.conf
echo "[Peer]"  >> $DIRW/cliente.conf
echo "PublicKey = /NOf4w094d9IsydGIm5lVzrNVEGXa16wu/h8eVpuRVs="  >> $DIRW/cliente.conf
echo "AllowedIPs = 192.168.252.0/22"  >> $DIRW/cliente.conf
echo "Endpoint = 45.170.252.107:51820"  >> $DIRW/cliente.conf
echo "PersistentKeepalive = 25"  >> $DIRW/cliente.conf

mv $DIRW/cliente.conf $DIRW/clientesWG/$nombreCliente-$nombreEmpresa.conf

#insertar datos en la tabla para la web
DB=wireguarddb
TABLE=wgtable
mysql $DB << EOF
INSERT INTO $TABLE ( \`host\`, \`ip\`, \`privatekey\`, \`publickey\` ) VALUES ("$nombreCliente.burff", "$nuevaIP", "$privateKey", "$publicKey");
EOF
