sed -i '/^\[reports\]$/,/^\[other\]$/ {
    s/^timeout=30$/timeout=120/
    s/^retries=2$/retries=5/
}' /stage/service.conf
sed -i 's/proxy_read_timeout 30s/proxy_read_timeout 120s/' /stage/proxy.conf
