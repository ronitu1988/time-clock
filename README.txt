TimeClock - local test app

1. npm install
2. npm start
3. Open http://localhost:3000
   Login: admin / admin123 (SuperAdmin)

Phone testing needs HTTPS for the camera:
  npx localtunnel --port 3000   (or: cloudflared tunnel --url http://localhost:3000)
Delete app.db to reset. Requires Node 18+.
