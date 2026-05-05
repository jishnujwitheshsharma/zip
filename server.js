require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const path = require('path');
const multer = require('multer');
const archiver = require('archiver');
const AdmZip = require('adm-zip');

const app = express();
const PORT = process.env.PORT || 5000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Multer for file uploads
const upload = multer({ storage: multer.memoryStorage() });

// MongoDB Connection
const mongoURI = process.env.MONGODB_URI || 'mongodb://localhost:27017/zipflow';
mongoose.connect(mongoURI)
    .then(() => console.log('Successfully connected to MongoDB.'))
    .catch(err => console.error('MongoDB connection error:', err));

// User Model
const UserSchema = new mongoose.Schema({
    username: { type: String, required: true, unique: true },
    email: { type: String, required: false },
    contact: { type: String, required: true },
    password: { type: String, required: true }
});
const User = mongoose.model('User', UserSchema);

// --- AUTH ROUTES ---

app.post('/signup', async (req, res) => {
    const { username, email, contact, password } = req.body;
    try {
        const existingUser = await User.findOne({ username });
        if (existingUser) return res.status(400).json({ message: "User already exists" });

        const salt = await bcrypt.genSalt(10);
        const hashedPassword = await bcrypt.hash(password, salt);

        const newUser = new User({ username, email: email || '', contact, password: hashedPassword });
        await newUser.save();
        res.status(201).json({ message: "User created successfully" });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

app.post('/login', async (req, res) => {
    const { identifier, password } = req.body;
    try {
        const user = await User.findOne({ $or: [{ username: identifier }, { email: identifier }] });
        if (!user) return res.status(400).json({ message: "Invalid credentials" });

        const isMatch = await bcrypt.compare(password, user.password);
        if (!isMatch) return res.status(400).json({ message: "Invalid credentials" });

        const token = jwt.sign({ id: user._id, username: user.username }, process.env.JWT_SECRET || 'zipflow_secret', { expiresIn: '24h' });
        res.json({ token, user: { username: user.username } });
    } catch (err) {
        res.status(500).json({ message: "Server error" });
    }
});

// --- ZIPFLOW CORE ROUTES ---

app.post('/compress', upload.array('filesToCompress'), (req, res) => {
    const zipName = req.body.zipName || 'archive';
    const archive = archiver('zip', { zlib: { level: 9 } });
    res.attachment(`${zipName}.zip`);
    archive.pipe(res);
    req.files.forEach(file => archive.append(file.buffer, { name: file.originalname }));
    archive.finalize();
});

app.post('/extract', upload.single('zipFile'), (req, res) => {
    try {
        const zip = new AdmZip(req.file.buffer);
        const zipEntries = zip.getEntries();
        const files = zipEntries.map(entry => ({ name: entry.entryName, isDirectory: entry.isDirectory }));
        res.json({ message: "Success", files });
    } catch (err) {
        res.status(500).json({ message: "Failed to extract" });
    }
});

// Serve Frontend (Flattened Structure)
app.use(express.static(__dirname));

// Handle all other routes by serving index.html (SPA)
app.use((req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));
