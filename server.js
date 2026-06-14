const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = 'taskify_super_secret_key_2026';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const getData = () => {
    if (!fs.existsSync('./users.json')) {
        fs.writeFileSync('./users.json', JSON.stringify({ users: [], tasks: [] }));
    }
    return JSON.parse(fs.readFileSync('./users.json'));
};
const saveData = (data) => fs.writeFileSync('./users.json', JSON.stringify(data, null, 2));

app.post('/api/auth/signup', async (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

    const data = getData();
    if (data.users.find(u => u.username.toLowerCase() === username.toLowerCase())) {
        return res.status(400).json({ error: 'Username already exists' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    const newUser = { id: Date.now().toString(), username, password: hashedPassword };
    
    data.users.push(newUser);
    saveData(data);
    res.status(201).json({ message: 'User created successfully' });
});

app.post('/api/auth/login', async (req, res) => {
    const { username, password } = req.body;
    const data = getData();
    const user = data.users.find(u => u.username.toLowerCase() === username.toLowerCase());

    if (!user || !(await bcrypt.compare(password, user.password))) {
        return res.status(401).json({ error: 'Invalid username or password' });
    }

    const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: '24h' });
    res.json({ token, username: user.username });
});

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ error: 'Access denied' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
};

app.get('/api/tasks', authenticateToken, (req, res) => {
    const data = getData();
    const userTasks = data.tasks.filter(t => t.userId === req.user.userId);
    res.json(userTasks);
});

app.post('/api/tasks', authenticateToken, (req, res) => {
    const data = getData();
    const newTask = { ...req.body, userId: req.user.userId };
    data.tasks.push(newTask);
    saveData(data);
    res.status(201).json(newTask);
});

app.put('/api/tasks/:id', authenticateToken, (req, res) => {
    const data = getData();
    data.tasks = data.tasks.map(t => (t.id === req.params.id && t.userId === req.user.userId) ? { ...t, ...req.body } : t);
    saveData(data);
    res.json({ success: true });
});

app.delete('/api/tasks/:id', authenticateToken, (req, res) => {
    const data = getData();
    data.tasks = data.tasks.filter(t => !(t.id === req.params.id && t.userId === req.user.userId));
    saveData(data);
    res.json({ success: true });
});

app.listen(PORT, () => console.log(`Taskify backend running on port ${PORT}`));
