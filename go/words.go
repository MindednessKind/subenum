package main

// defaultWords 内置爆破字典（--brute 时使用，可用 --wordlist 覆盖）。
const defaultWords = `
www www1 www2 www3 mail mail1 mail2 smtp smtp1 smtp2 pop pop3 imap imap4
webmail mx mx1 mx2 ns ns1 ns2 ns3 dns dns1 dns2 ftp ftps sftp ssh remote
vpn sslvpn webvpn oa erp crm hrm ehr cms portal admin admin2 manage manager
console dashboard api api1 api2 api3 openapi openapi2 gateway gw proxy waf
cdn static img image images upload file files download doc docs wiki git
gitlab github gitee svn jenkins ci cd build dev develop development dev1
dev2 test test1 test2 test3 testing stage staging uat pre preprod prod
production demo demo2 sandbox beta alpha app apps m mobile wap h5 web blog
news shop store pay payment order oms wms scm pos bi report reports data db
db1 db2 mysql mysql1 redis redis1 mongo mongo1 es elasticsearch kafka zk
zookeeper hadoop hdfs k8s kube kubernetes docker registry harbor nexus repo
maven npm pypi mirror mirrors monitor monitoring zabbix grafana prometheus
kibana elk log logs nagios cacti backup bak old new v1 v2 v3 internal
intranet extranet office lync exch exchange owa autodiscover mailgw spam
antivirus edr soc siem itsm help helpdesk support service services ticket
kf callcenter cc survey activity act campaign market marketing mp wechat
weixin wx mini miniprogram uc sso auth login oauth id idp cas ldap ad dc dc1
dc2 print printer scan tftp ntp syslog relay edge origin pub public private
secure devops sre ops operation system core base common infra cloud azure
aws aliyun tencent huawei zentao jira confluence sonar sonarqube rabbitmq mq
activemq nacos consul etcd apollo config cmdb oss s3 cos obs minio ceph nfs
smb nas vcenter esxi vsphere kvm xen hyperv master node1 node2 worker mysql2
pg postgres oracle mssql sqlserver o365 office365 okta mfa otp sms msg
message push notify notification email edm newsletter subscribe assets asset
res resource resources video vod live stream rtmp hls player tv radio music
podcast forum bbs community social union open test-api dev-api api-dev
api-test api-prod uat-api prod-api api-gateway apigw gw2 mail3 ns4 cdn1 cdn2
static1 static2 img1 img2 file1 file2 oss1 oss2 nas1 backup1 db3 db4 test4
test5 host host1 host2 web1 web2 app1 app2 app3 api4 api5 vip lb lb1 nginx
haproxy kong traefik istio linkerd jaeger zipkin skywalking sentry
`
