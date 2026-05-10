const express = require('express');
const Mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const app = express();
require('dotenv').config();
app.use(express.json());
app.use(cors());


// ---------------- DB ----------------
const connectDB = async () => {
    await Mongoose.connect(process.env.DBCONN);
    console.log("Database Connected");
};

// ---------------- User Schema ----------------
const UserSchema = new Mongoose.Schema({
    email: String,
    password: String,
});
const User = Mongoose.model("User", UserSchema);


// ---------------- Student Schema ----------------
const StudentSchema = new Mongoose.Schema({
    name: String,
    email: String,
    userId: String, // student belongs to this user
});
const Student = Mongoose.model("Student", StudentSchema);


// ---------------- Auth Middleware ----------------
const verifyToken = (req, res, next) => {
    const token = req.headers["authorization"];
    if (!token) return res.status(401).json({ error: "Missing token" });
    jwt.verify(token, process.env.SECRET, (err, decoded) => {
        if (err) return res.status(401).json({ error: "Invalid token" });
        req.user = decoded;
        next();
    });
};





// ---------------- AUTH ROUTES ----------------
// Register
app.post("/register", async (req, res) => {
    const { email, password } = req.body;
    if (!email || !password)
        return res.status(400).json({ error: "Email and password are required" });
    const exists = await User.findOne({ email });
    if (exists)
        return res.status(400).json({ error: "Email already exists" });
    const hashed = await bcrypt.hash(password, 10);
    const user = new User({ email, password: hashed });
    await user.save();
    res.json({ message: "User registered" });
});

// Login
app.post("/login", async (req, res) => {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: "User not found" });
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(400).json({ error: "Wrong password" });
    const token = jwt.sign({ id: user._id }, process.env.SECRET);
    res.json({ token });
});


// ---------------- STUDENT ROUTES ----------------

// Get only user's students
app.get("/students", verifyToken, async (req, res) => {
    const students = await Student.find({ userId: req.user.id });
    res.json(students);
});

// Create student with userId
app.post("/students", verifyToken, async (req, res) => {
    if (!req.body.name || !req.body.email)
        return res.status(400).json({ error: "Name and email required" });
    const student = new Student({
        ...req.body,
        userId: req.user.id,
    });
    await student.save();
    res.json(student);
});

// Delete only your own student
app.delete("/students/:id", verifyToken, async (req, res) => {
    await Student.findOneAndDelete({
        _id: req.params.id,
        userId: req.user.id
    });
    res.json({ message: "Student deleted" });
});


// Update only your own student
app.put("/students/:id", verifyToken, async (req, res) => {
    const student = await Student.findOneAndUpdate(
        { _id: req.params.id, userId: req.user.id },
        req.body,
        { new: true }
    );
    res.json(student);
});


// ---------------- START SERVER ----------------
app.listen(process.env.PORT , () => {
    connectDB();
    console.log("server is running");
});