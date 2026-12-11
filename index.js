import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
import cors from 'cors';
import 'dotenv/config'
import multer from 'multer';
import Stripe from 'stripe';


const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

const app = express();
const port = process.env.PORT || 5000;

//middleware
app.use(express.json());
app.use(cors());
const upload = multer();

const client = new MongoClient(`mongodb+srv://${process.env.DB_user}:${process.env.DB_PASSWORD}@cluster0.6vubl8n.mongodb.net/`);

console.log(client);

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
const database = connectedClient.db("rentoradb");
const users = database.collection("user");
const products = database.collection("products");
const payments = database.collection("payments");

app.get('/', (req, res) => {
  res.send('Hello World!');
});

app.get('/users', async (req, res) => {
  const cursor = users.find({});
  const result = await cursor.toArray();
  res.send(result);
})
// products post related apis
app.get('/products', async (req, res) => {

  const query = {};
  console.log('query', req.query)
  if (req.query) {
    if (req.query.category) {
      query.category = { $regex: req.query.category, $options: 'i' };
    }

    if (req.query.status) {
      query.status = { $regex: req.query.status, $options: 'i' };
    }
    const filters = ['status', 'brand', 'location', 'rentalType', 'condition'];

    Object.entries(req.query).forEach(([key, value]) => {
      if (filters.includes(key)) {
        query[key] = { $regex: value, $options: 'i' };
      }
    });
  }

  const cursor = products.find(query);
  const result = await cursor.toArray();
  res.send(result);
})

app.get('/products/:id', async (req, res) => {
  const { id } = req.params;
  if (!ObjectId.isValid(id)) {
    return res.status(400).send({ message: 'Invalid product id' });
  }
  const product = await products.findOne({ _id: new ObjectId(id) });
  if (!product) {
    return res.status(404).send({ message: 'Product not found' });
  }
  res.send(product);
});


app.post('/products', upload.none(), async (req, res) => {
  const product = req.body;
  const result = await products.insertOne(product);
  res.send(result)
})

app.delete('/products/:id', async (req, res) => {
  const id = req.params.id;
  const query = { _id: new ObjectId(id) };
  const result = await products.deleteOne(query);
  res.send(result);
})

//payment post related apis

app.post('/payments/checkout-verify', async (req, res) => {
  const { sessionId } = req.body;

  if (!sessionId) {
    return res.send({ success: false, message: 'Missing sessionId' });
  }

  const {
   
    status,
    payment_status,
    customer_email,
    metadata,
    payment_intent,
  } = await stripe.checkout.sessions.retrieve(sessionId);

  if (status === 'complete' && payment_status === 'paid') {

    const sessionQuery = { sessionId };
const existingPayment = await payments.findOne(sessionQuery);
    if (existingPayment) {
      return res.send({ success: false, message: 'Payment already recorded' });
    }


    const payment = {
       sessionId,
      status,
      payment_status,
      customer_email,
      userId: metadata.userId,
      payment_date: new Date(),
      payment_intent,
    }

    const result = await payments.insertOne(payment);

    const query = { _id: new ObjectId(metadata.userId) };

    const updatedDoc = {
      $set: {
        payment_status: 'paid',
      }
    };
    const updateResult = await users.updateOne(
      query, updatedDoc

    );
    res.send({ success: true, result });
    return
  }
  res.send({ success: false, message: 'Payment not completed or not paid' });

})

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});