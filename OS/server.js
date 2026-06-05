const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');
const path = require('path');
require('dotenv').config();

const app = express();

// Middleware
app.use(express.json());
app.use(cookieParser());
app.use(cors({
  origin: process.env.CLIENT_URL || 'http://localhost:3000',
  credentials: true,
}));

// Serve static files
app.use(express.static(path.join(__dirname, 'public')));

// MongoDB Connection
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017/lifeos', {
  useNewUrlParser: true,
  useUnifiedTopology: true,
})
.then(() => console.log('✅ MongoDB connected'))
.catch(err => console.error('MongoDB connection error:', err));

// ==================== SCHEMAS ====================

// User Schema
const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  createdAt: { type: Date, default: Date.now },
});

userSchema.pre('save', async function(next) {
  if (!this.isModified('password')) return next();
  this.password = await bcrypt.hash(this.password, 10);
  next();
});

userSchema.methods.comparePassword = async function(candidatePassword) {
  return bcrypt.compare(candidatePassword, this.password);
};

// Goal Schema
const goalSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  title: { type: String, required: true },
  category: { type: String, required: true },
  target: { type: String, required: true },
  targetValue: { type: Number },
  currentValue: { type: Number, default: 0 },
  unit: { type: String, default: '' },
  deadline: { type: Date },
  system: {
    description: { type: String, default: '' },
    steps: [{ type: String }],
  },
  metrics: [{
    name: String,
    target: String,
    unit: String,
  }],
  leverageVariables: [{
    name: String,
    impact: String,
    isSignal: Boolean,
    isCustom: { type: Boolean, default: false },
  }],
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now },
});

// Daily Log Schema
const dailyLogSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  date: { type: String, required: true },
  hourlyEntries: [{
    timeSlot: String,
    task: String,
    goalId: String,
    goalTitle: String,
    description: String,
    energy: Number,
  }],
  achievements: [{ type: String }],
  metricLogs: [{
    goalId: String,
    goalTitle: String,
    metricName: String,
    unit: String,
    value: Number,
  }],
  journal: {
    outcome: String,
    cause: String,
    leverage: String,
    noise: String,
    pattern: String,
    optimization: String,
  },
  overallScore: { type: Number, default: 0 },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now },
});

dailyLogSchema.index({ userId: 1, date: 1 }, { unique: true });

// Review Schema
const reviewSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true },
  type: { type: String, enum: ['weekly', 'monthly'], required: true },
  period: { type: String, required: true },
  biggestWin: { type: String, default: '' },
  wins: [{ type: String }],
  failures: [{ type: String }],
  lessons: [{ type: String }],
  signalExtraction: {
    optimization: { type: String, default: '' },
  },
  createdAt: { type: Date, default: Date.now },
});

const User = mongoose.model('User', userSchema);
const Goal = mongoose.model('Goal', goalSchema);
const DailyLog = mongoose.model('DailyLog', dailyLogSchema);
const Review = mongoose.model('Review', reviewSchema);

// ==================== AUTH MIDDLEWARE ====================

const authenticateToken = (req, res, next) => {
  const token = req.cookies.token || req.headers.authorization?.split(' ')[1];
  
  if (!token) {
    return res.status(401).json({ error: 'Authentication required' });
  }

  try {
    const decoded = jwt.verify(token, process.env.JWT_SECRET || 'your-secret-key');
    req.userId = decoded.userId;
    next();
  } catch (error) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
};

// ==================== AUTH ROUTES ====================

app.post('/api/auth/register', async (req, res) => {
  try {
    const { name, email, password } = req.body;
    
    const existingUser = await User.findOne({ email });
    if (existingUser) {
      return res.status(400).json({ error: 'Email already registered' });
    }

    const user = new User({ name, email, password });
    await user.save();

    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET || 'your-secret-key', {
      expiresIn: '7d',
    });

    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.json({ user: { id: user._id, name: user.name, email: user.email } });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    
    const user = await User.findOne({ email });
    if (!user) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const isValid = await user.comparePassword(password);
    if (!isValid) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = jwt.sign({ userId: user._id }, process.env.JWT_SECRET || 'your-secret-key', {
      expiresIn: '7d',
    });

    res.cookie('token', token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.json({ user: { id: user._id, name: user.name, email: user.email } });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie('token');
  res.json({ message: 'Logged out' });
});

app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.userId).select('-password');
    res.json({ user });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==================== GOAL ROUTES ====================

app.get('/api/goals', authenticateToken, async (req, res) => {
  try {
    const goals = await Goal.find({ userId: req.userId }).sort({ createdAt: -1 });
    res.json(goals);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/goals', authenticateToken, async (req, res) => {
  try {
    const goal = new Goal({
      ...req.body,
      userId: req.userId,
    });
    await goal.save();
    res.json(goal);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.put('/api/goals/:id', authenticateToken, async (req, res) => {
  try {
    const goal = await Goal.findOne({ _id: req.params.id, userId: req.userId });
    if (!goal) {
      return res.status(404).json({ error: 'Goal not found' });
    }
    
    Object.assign(goal, req.body);
    goal.updatedAt = new Date();
    await goal.save();
    res.json(goal);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.patch('/api/goals/:id/progress', authenticateToken, async (req, res) => {
  try {
    const { currentValue } = req.body;
    const goal = await Goal.findOne({ _id: req.params.id, userId: req.userId });
    if (!goal) {
      return res.status(404).json({ error: 'Goal not found' });
    }
    
    goal.currentValue = currentValue;
    goal.updatedAt = new Date();
    await goal.save();
    res.json(goal);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/goals/:id', authenticateToken, async (req, res) => {
  try {
    const goal = await Goal.findOneAndDelete({ _id: req.params.id, userId: req.userId });
    if (!goal) {
      return res.status(404).json({ error: 'Goal not found' });
    }
    res.json({ message: 'Goal deleted' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==================== DAILY LOG ROUTES ====================

app.get('/api/logs/daily', authenticateToken, async (req, res) => {
  try {
    const { date } = req.query;
    let log = await DailyLog.findOne({ userId: req.userId, date });
    
    if (!log) {
      // Return empty log structure
      log = {
        hourlyEntries: [],
        achievements: [],
        metricLogs: [],
        journal: {},
        overallScore: 0,
      };
    }
    res.json(log);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/logs/daily', authenticateToken, async (req, res) => {
  try {
    const { date, hourlyEntries, achievements, metricLogs, journal, overallScore } = req.body;
    
    let log = await DailyLog.findOne({ userId: req.userId, date });
    
    if (log) {
      // Update existing log
      if (hourlyEntries !== undefined) log.hourlyEntries = hourlyEntries;
      if (achievements !== undefined) log.achievements = achievements;
      if (metricLogs !== undefined) log.metricLogs = metricLogs;
      if (journal !== undefined) log.journal = journal;
      if (overallScore !== undefined) log.overallScore = overallScore;
      log.updatedAt = new Date();
    } else {
      // Create new log
      log = new DailyLog({
        userId: req.userId,
        date,
        hourlyEntries: hourlyEntries || [],
        achievements: achievements || [],
        metricLogs: metricLogs || [],
        journal: journal || {},
        overallScore: overallScore || 0,
      });
    }
    
    await log.save();
    res.json(log);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==================== REVIEW ROUTES ====================

app.get('/api/reviews', authenticateToken, async (req, res) => {
  try {
    const reviews = await Review.find({ userId: req.userId }).sort({ createdAt: -1 });
    res.json(reviews);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/reviews', authenticateToken, async (req, res) => {
  try {
    const review = new Review({
      ...req.body,
      userId: req.userId,
    });
    await review.save();
    res.json(review);
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.delete('/api/reviews/:id', authenticateToken, async (req, res) => {
  try {
    const review = await Review.findOneAndDelete({ _id: req.params.id, userId: req.userId });
    if (!review) {
      return res.status(404).json({ error: 'Review not found' });
    }
    res.json({ message: 'Review deleted' });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==================== ANALYTICS ROUTES ====================

app.get('/api/analytics/summary', authenticateToken, async (req, res) => {
  try {
    // Get last 30 days of logs
    const today = new Date();
    const thirtyDaysAgo = new Date(today);
    thirtyDaysAgo.setDate(thirtyDaysAgo.getDate() - 30);
    
    const startDate = thirtyDaysAgo.toISOString().split('T')[0];
    const endDate = today.toISOString().split('T')[0];
    
    const logs = await DailyLog.find({
      userId: req.userId,
      date: { $gte: startDate, $lte: endDate },
    }).sort({ date: 1 });
    
    // Heatmap data
    const heatmap = logs.map(log => ({
      date: log.date,
      score: log.overallScore,
    }));
    
    // Time allocation by goal
    const timeAlloc = {};
    logs.forEach(log => {
      log.hourlyEntries.forEach(entry => {
        if (entry.goalTitle) {
          timeAlloc[entry.goalTitle] = (timeAlloc[entry.goalTitle] || 0) + 1;
        }
      });
    });
    
    // Goals progress
    const goals = await Goal.find({ userId: req.userId });
    const goalsProgress = goals.map(goal => ({
      title: goal.title,
      category: goal.category,
      targetValue: goal.targetValue,
      currentValue: goal.currentValue,
    }));
    
    // Energy averages by hour
    const energyByHour = {};
    logs.forEach(log => {
      log.hourlyEntries.forEach(entry => {
        if (entry.energy && entry.timeSlot) {
          if (!energyByHour[entry.timeSlot]) {
            energyByHour[entry.timeSlot] = { total: 0, count: 0 };
          }
          energyByHour[entry.timeSlot].total += entry.energy;
          energyByHour[entry.timeSlot].count += 1;
        }
      });
    });
    
    const energyAvg = Object.entries(energyByHour).map(([hour, data]) => ({
      hour,
      avg: Math.round((data.total / data.count) * 10) / 10,
    })).sort((a, b) => parseInt(a.hour) - parseInt(b.hour));
    
    res.json({
      heatmap,
      timeAlloc,
      goals: goalsProgress,
      energyAvg,
    });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ==================== SERVE FRONTEND ====================

// Serve the main index.html for all other routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ==================== START SERVER ====================

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📍 http://localhost:${PORT}`);
});