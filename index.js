require('dotenv').config();
const express = require('express');
const axios = require('axios');
const dns = require('dns').promises;
const { exec } = require('child_process');
const whois = require('whois-json');
const nmap = require('node-nmap');

const app = express();
const PORT = 8000;

const API_TOKEN = process.env.NETTOOLS_API_TOKEN;

// Middleware de vérification du token
app.use((req, res, next) => {
    const token = req.header('X-API-KEY');
    if (!token || token !== API_TOKEN) {
        return res.status(401).json({ error: "Invalid API token" });
    }
    next();
});

// -------------------
// Ping ICMP
// -------------------
app.get('/ping/:host', (req, res) => {
    const host = req.params.host;
    exec(`ping -c 4 ${host}`, (err, stdout, stderr) => {
        if (err) return res.status(400).json({ error: stderr });
        res.json({ host, result: stdout });
    });
});

// -------------------
// Traceroute
// -------------------
app.get('/traceroute/:host', (req, res) => {
    const host = req.params.host;
    exec(`traceroute ${host}`, (err, stdout, stderr) => {
        if (err) return res.status(400).json({ error: stderr });
        res.json({ host, result: stdout });
    });
});

// -------------------
// Port scan
// -------------------
app.get('/scan/:host', (req, res) => {
    const host = req.params.host;
    const ports = req.query.ports || '1-1024';
    nmap.nmapLocation = "nmap"; // path to nmap binary
    const quickscan = new nmap.NmapScan(host, `-p ${ports}`);
    quickscan.on('complete', (data) => res.json(data));
    quickscan.on('error', (error) => res.status(400).json({ error }));
    quickscan.startScan();
});

// -------------------
// DNS lookup
// -------------------
app.get('/dns/:host', async (req, res) => {
    const host = req.params.host;
    try {
        const types = ['A','AAAA','MX','NS','TXT'];
        const result = {};
        for (const t of types) {
            try { result[t] = await dns.resolve(host, t); }
            catch { result[t] = [] }
        }
        res.json({ host, records: result });
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

// -------------------
// WHOIS lookup
// -------------------
app.get('/whois/:domain', async (req, res) => {
    try {
        const data = await whois(req.params.domain);
        res.json(data);
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

// -------------------
// HTTP headers checker
// -------------------
app.get('/http-headers', async (req, res) => {
    const url = req.query.url;
    if (!url) return res.status(400).json({ error: "Missing URL parameter" });
    try {
        const response = await axios.get(url);
        res.json({ url, headers: response.headers });
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

// -------------------
// GeoIP lookup
// -------------------
app.get('/geoip/:ip', async (req, res) => {
    const ip = req.params.ip;
    try {
        const r = await axios.get(`https://ipapi.co/${ip}/json/`);
        res.json(r.data);
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

// -------------------
// Subnet calculator
// -------------------
app.get('/subnet', (req, res) => {
    const cidr = req.query.cidr;
    if (!cidr) return res.status(400).json({ error: "Missing cidr parameter" });
    try {
        const [net, bits] = cidr.split('/');
        const ip = require('ip');
        const subnetInfo = ip.cidrSubnet(cidr);
        res.json({
            network: subnetInfo.networkAddress,
            broadcast: subnetInfo.broadcastAddress,
            num_addresses: subnetInfo.numHosts,
            hosts: subnetInfo.firstAddress + " - " + subnetInfo.lastAddress
        });
    } catch (err) {
        res.status(400).json({ error: err.message });
    }
});

app.listen(PORT, () => {
    console.log(`NetTools API running on http://0.0.0.0:${PORT}`);
});

