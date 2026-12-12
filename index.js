import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import { MongoClient } from 'mongodb';

const app = express();
const port = process.env.PORT || 5000;

// Configure CORS
app.use(cors({
  origin: process.env.CLIENT_URL,
  credentials: true
}));

app.use(express.json());

const client = new MongoClient(process.env.MONGODB_URI);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log("You successfully connected to MongoDB!");
    return client;
  } catch (err) {
    console.dir(err);
  }
}

const connectedClient = await connectToMongoDB();  
const db = connectedClient.db('pizzahubdb');
const menuitemCollection = db.collection('menuitems');

// Home route
app.get('/', (req, res) => {
  res.send('Hello World!');
});

// Add menu item
app.post('/add-menuitem', async (req, res) => {
  const data = req.body;

  const result = await menuitemCollection.insertOne(data); //কালেকশনের মধ্যে একটা ডেটা insert হবে 
  res.send({result});
  console.log(result);
});


//http://localhost:5000/menuitems  // get api url

app.get('/menuitems', async(req, res) => {
  const result = await menuitemCollection.find().toArray();  // collection থেকে ডেটা টা নিতে হবে (find করলে collection এর সব ডেটা আসবে) 
								// তারপর  array  তে  convert করতে হবে    
  res.send(result);   // server ব্রাউজারে দেখার জন্যে
})


app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});
