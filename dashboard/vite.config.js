import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'
import fs from 'fs'
import path from 'path'

function netguardFirewallPlugin() {
  return {
    name: 'netguard-firewall-middleware',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        try {
          const configPath = path.resolve('../data/firewall_config.json')
          if (fs.existsSync(configPath)) {
            const config = JSON.parse(fs.readFileSync(configPath, 'utf-8'))
            if (config.enabled) {
              const blockedIps = config.blocked_ips || []
              const blockedDetails = config.blocked_details || {}
              const rawIp = req.socket.remoteAddress || ''
              const clientIp = rawIp.replace(/^.*:/, '') // handles ::ffff:192.168.0.117

              if (blockedIps.includes(clientIp) || Object.keys(blockedDetails).includes(clientIp)) {
                const detail = blockedDetails[clientIp] || {}
                res.statusCode = 403
                res.setHeader('Content-Type', 'text/html')
                res.end(`<!DOCTYPE html>
<html>
<head><title>403 Forbidden - NetGuard DDoS Protection</title></head>
<body style="background:#0b132b;color:#f87171;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;">
    <div style="background:#1c2541;border:1px solid #ef4444;border-radius:12px;padding:40px;max-width:520px;text-align:center;">
        <h1 style="color:#ef4444;margin:0 0 12px 0;">403 FORBIDDEN - ACCESS DENIED</h1>
        <p style="color:#cbd5e1;">Your IP address <span style="background:rgba(239,68,68,0.2);color:#fca5a5;padding:4px 8px;border-radius:4px;font-weight:bold;">${clientIp}</span> has been <strong>BLOCKED</strong> by NetGuard AI Firewall.</p>
        <p style="color:#cbd5e1;"><strong>Reason:</strong> ${detail.reason || 'DDoS Protection Threshold Exceeded'}</p>
        <p style="color:#64748b;font-size:12px;margin-top:20px;">NetGuard Automated Mitigation Engine</p>
    </div>
</body>
</html>`)
                return
              }
            }
          }
        } catch (e) {}
        next()
      })
    }
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), netguardFirewallPlugin()],
})
