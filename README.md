# Share your files with encryption

## Deployment

### building

```
# 1- bundle the client
bun run build

# 2- copy index.ts to dist folder
cp src/index.ts dist

# 3- compile the whole solution to a single binary
bun run compile

# 4- move to the server and run with systemd or other solutions

# 5- give write permission to the user and/or group that is going to run this
sudo chown -R (user):(group) ./
sudo chmod -R g+w (uploadDir)/

# 6- give execute permission to the binary
sudo chmod +x (uploadDir)/(binary)
```

### systemd

```
[Unit]
Description=Share Encrypted Files by mohas
After=network.target

[Service]
Type=simple
User= # change this 
Group= # change this
WorkingDirectory=  # change this (containing directory of binary)
ExecStart= # change this (path of binary)
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```
