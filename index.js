import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
import cors from 'cors';
import 'dotenv/config';
import multer from 'multer';
import Stripe from 'stripe';
import jwt from 'jsonwebtoken';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

const app = express();
const port = process.env.PORT || 5000;

// Middleware
app.use(express.json());
app.use(cors());
const upload = multer();

const client = new MongoClient(
  `mongodb+srv://${process.env.DB_user}:${process.env.DB_PASSWORD}@cluster0.6vubl8n.mongodb.net/`
);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log('You successfully connected to MongoDB!');
    return client;
  } catch (err) {
    console.dir(err);
  }
}

const connectedClient = await connectToMongoDB();
const database = connectedClient.db('rentoradb');
const users = database.collection('user');
const sessions = database.collection('session');
const products = database.collection('products');
const payments = database.collection('payments');
const rentals = database.collection('rentals');
const favorites = database.collection('favorites');

const USER_ROLES = { customer: 'Customer', owner: 'Owner', admin: 'Admin' };
const PRODUCT_STATUSES = ['Pending', 'Approved', 'Rejected'];
const RENTAL_STATUSES = ['pending', 'confirmed', 'completed', 'cancelled', 'rejected'];
const PAYMENT_STATUSES = ['unpaid', 'paid', 'refunded'];
const RENTAL_UNIT_DAYS = { Daily: 1, Weekly: 7, Monthly: 30 };
const JWT_SECRET = process.env.JWT_SECRET;

/** Keep role values consistent with the app's Role type. */
function normalizeUserRole(value) {
  const key = String(value ?? '').toLowerCase();
  return USER_ROLES[key] ?? 'Customer';
}

function matchProductStatus(value) {
  const key = String(value ?? '').trim().toLowerCase();
  return PRODUCT_STATUSES.find((status) => status.toLowerCase() === key) ?? '';
}

function normalizeRentalType(value) {
  return value === 'Weekly' || value === 'Monthly' ? value : 'Daily';
}

function readNumber(value, fallback = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function parseOptionalNumber(value) {
  if (value === undefined || value === null || String(value).trim() === '') {
    return null;
  }
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}

function escapeRegex(value) {
  return String(value ?? '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function asyncHandler(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

// ---------------------------------------------------------------------------
// Authentication / authorization
// ---------------------------------------------------------------------------

function getBearerToken(req) {
  const header = req.headers.authorization;
  if (!header || typeof header !== 'string') return null;
  const [scheme, token] = header.split(' ');
  if (!token || scheme.toLowerCase() !== 'bearer') return null;
  return token.trim();
}

function sessionIsExpired(session) {
  if (!session?.expiresAt) return false;
  const expiresAt = new Date(session.expiresAt).getTime();
  return Number.isFinite(expiresAt) && expiresAt < Date.now();
}

async function findUserById(userId) {
  if (!ObjectId.isValid(userId)) return null;
  return users.findOne({ _id: new ObjectId(userId) });
}

/**
 * Accept a signed JWT first, then fall back to a Better Auth session token.
 * The user is always reloaded from MongoDB so role changes apply immediately.
 */
async function resolveTokenUser(token) {
  if (!token) return null;

  if (JWT_SECRET) {
    try {
      const payload = jwt.verify(token, JWT_SECRET);
      const userId =
        typeof payload === 'object'
          ? payload.sub || payload.userId || payload.id
          : null;
      if (userId) {
        const user = await findUserById(String(userId));
        if (user) return user;
      }
    } catch {
      // Not a valid JWT; try it as a Better Auth session token below.
    }
  }

  const session = await sessions.findOne({ token });
  if (!session || sessionIsExpired(session)) return null;
  return findUserById(String(session.userId));
}

const verifyToken = async (req, res, next) => {
  try {
    const token = getBearerToken(req);
    if (!token) {
      return res.status(401).send({ message: 'Authorization token is required' });
    }

    const user = await resolveTokenUser(token);
    if (!user) {
      return res.status(401).send({ message: 'Invalid authorization token' });
    }

    req.user = user;
    req.authToken = token;
    next();
  } catch (error) {
    next(error);
  }
};

/** Attaches req.user when a valid token is present, but never blocks guests. */
const optionalAuth = async (req, res, next) => {
  try {
    const token = getBearerToken(req);
    if (token) {
      const user = await resolveTokenUser(token);
      if (user) {
        req.user = user;
        req.authToken = token;
      }
    }
    next();
  } catch {
    next();
  }
};

function requireRole(role) {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).send({ message: 'Authorization token is required' });
    }

    if (normalizeUserRole(req.user.role).toLowerCase() !== role.toLowerCase()) {
      return res
        .status(403)
        .send({ message: `Access denied. ${role} role required.` });
    }

    next();
  };
}

const verifyRenter = requireRole('Customer');
const verifyCustomer = verifyRenter;
const verifyOwner = requireRole('Owner');
const verifyAdmin = requireRole('Admin');

// Issue a JWT after verifying either a Better Auth session token or a JWT.
app.post('/auth/token', verifyToken, (req, res) => {
  if (!JWT_SECRET) {
    return res.status(500).send({ message: 'JWT_SECRET is not configured on the server' });
  }

  const userId = req.user._id.toString();
  const token = jwt.sign(
    {
      sub: userId,
      userId,
      email: req.user.email ?? '',
      name: req.user.name ?? '',
      role: normalizeUserRole(req.user.role),
    },
    JWT_SECRET,
    { expiresIn: '7d' }
  );

  res.send({ token, expiresIn: 60 * 60 * 24 * 7 });
});

app.get('/', (req, res) => {
  res.send('Hello World!');
});

// ---------------------------------------------------------------------------
// Users (admin only)
// ---------------------------------------------------------------------------

app.get(
  '/users',
  verifyToken,
  verifyAdmin,
  asyncHandler(async (req, res) => {
    const result = await users
      .find(
        {},
        { projection: { name: 1, email: 1, role: 1, createdAt: 1 } }
      )
      .sort({ createdAt: -1 })
      .toArray();

    res.send(
      result.map((user) => ({
        ...user,
        role: normalizeUserRole(user.role),
      }))
    );
  })
);

app.patch(
  '/users/:id/role',
  verifyToken,
  verifyAdmin,
  asyncHandler(async (req, res) => {
    const { id } = req.params;

    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: 'Invalid user id' });
    }

    const key = String(req.body?.role ?? '').toLowerCase();
    const role = USER_ROLES[key];

    if (!role) {
      return res.status(400).send({
        message: 'Role must be Customer, Owner or Admin',
      });
    }

    const result = await users.updateOne(
      { _id: new ObjectId(id) },
      { $set: { role, updatedAt: new Date() } }
    );

    if (!result.matchedCount) {
      return res.status(404).send({ message: 'User not found' });
    }

    const user = await users.findOne(
      { _id: new ObjectId(id) },
      { projection: { name: 1, email: 1, role: 1, createdAt: 1 } }
    );

    res.send({
      success: true,
      user: { ...user, role: normalizeUserRole(user.role) },
    });
  })
);

// ---------------------------------------------------------------------------
// Products / equipment
// ---------------------------------------------------------------------------

/**
 * Public catalog endpoint with server-side search, filters, sorting and limit.
 * Guests and Customers only see Approved listings. Owners can see all statuses
 * for their own listings, and Admins can see every status.
 */
app.get(
  '/products',
  optionalAuth,
  asyncHandler(async (req, res) => {
    const query = req.query ?? {};
    const match = {};

    const role = req.user ? normalizeUserRole(req.user.role) : null;
    const selfId = req.user?._id ? req.user._id.toString() : null;
    const isAdmin = role === 'Admin';

    const requestedOwnerId =
      typeof query.ownerid === 'string' ? query.ownerid.trim() : '';
    const requestedStatus = matchProductStatus(query.status);
    const isSelfOwner =
      role === 'Owner' && Boolean(selfId) && requestedOwnerId === selfId;

    if (requestedOwnerId) {
      match.ownerid = requestedOwnerId;
    }

    if (requestedStatus) {
      if (requestedStatus !== 'Approved' && !isAdmin && !isSelfOwner) {
        return res
          .status(403)
          .send({ message: 'You are not allowed to view listings with this status' });
      }
      match.status = { $regex: `^${escapeRegex(requestedStatus)}$`, $options: 'i' };
    } else if (!isAdmin && !isSelfOwner) {
      match.status = { $regex: '^Approved$', $options: 'i' };
    }

    const searchText =
      typeof query.name === 'string' && query.name.trim()
        ? query.name.trim()
        : typeof query.search === 'string'
          ? query.search.trim()
          : '';

    if (searchText) {
      const regex = new RegExp(escapeRegex(searchText), 'i');
      match.$or = ['name', 'category', 'brand', 'model', 'location', 'description'].map(
        (field) => ({ [field]: regex })
      );
    }

    if (typeof query.location === 'string' && query.location.trim()) {
      match.location = {
        $regex: escapeRegex(query.location.trim()),
        $options: 'i',
      };
    }

    if (typeof query.category === 'string' && query.category.trim()) {
      match.category = {
        $regex: escapeRegex(query.category.trim()),
        $options: 'i',
      };
    }

    const requestedRentalType =
      typeof query.rentalType === 'string' && query.rentalType.trim()
        ? query.rentalType.trim()
        : typeof query.type === 'string' && query.type.trim()
          ? query.type.trim()
          : '';

    if (requestedRentalType && requestedRentalType.toLowerCase() !== 'all') {
      match.rentalType = {
        $regex: `^${escapeRegex(requestedRentalType)}$`,
        $options: 'i',
      };
    }

    if (typeof query.condition === 'string' && query.condition.trim()) {
      match.condition = {
        $regex: escapeRegex(query.condition.trim()),
        $options: 'i',
      };
    }

    if (typeof query.brand === 'string' && query.brand.trim()) {
      match.brand = {
        $regex: escapeRegex(query.brand.trim()),
        $options: 'i',
      };
    }

    const minPrice = parseOptionalNumber(query.minPrice ?? query.min);
    const maxPrice = parseOptionalNumber(query.maxPrice ?? query.max);
    const availability =
      typeof query.availability === 'string'
        ? query.availability.trim().toLowerCase()
        : '';

    const pipeline = [{ $match: match }];
    pipeline.push({
      $addFields: {
        _priceValue: {
          $convert: { input: '$price', to: 'double', onError: 0, onNull: 0 },
        },
        _quantityValue: {
          $convert: { input: '$quantity', to: 'double', onError: 0, onNull: 0 },
        },
      },
    });

    const numericMatch = {};

    if (minPrice !== null || maxPrice !== null) {
      numericMatch._priceValue = {};
      if (minPrice !== null) numericMatch._priceValue.$gte = minPrice;
      if (maxPrice !== null) numericMatch._priceValue.$lte = maxPrice;
    }

    if (availability === 'available') {
      numericMatch._quantityValue = { $gt: 0 };
    } else if (availability === 'unavailable') {
      numericMatch._quantityValue = { $lte: 0 };
    }

    if (Object.keys(numericMatch).length > 0) {
      pipeline.push({ $match: numericMatch });
    }

    const sortKey =
      typeof query.sort === 'string' ? query.sort.trim().toLowerCase() : 'recent';
    let sortSpec = { createdAt: -1, _id: -1 };

    if (sortKey === 'low' || sortKey === 'price-asc') {
      sortSpec = { _priceValue: 1, createdAt: -1 };
    } else if (sortKey === 'high' || sortKey === 'price-desc') {
      sortSpec = { _priceValue: -1, createdAt: -1 };
    }

    pipeline.push({ $sort: sortSpec });

    if (query.limit !== undefined) {
      const limit = Math.floor(readNumber(query.limit, 0));
      if (limit > 0) {
        pipeline.push({ $limit: Math.min(limit, 200) });
      }
    }

    pipeline.push({ $project: { _priceValue: 0, _quantityValue: 0 } });

    const result = await products.aggregate(pipeline).toArray();
    res.send(result);
  })
);

app.get(
  '/products/:id',
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: 'Invalid product id' });
    }
    const product = await products.findOne({ _id: new ObjectId(id) });
    if (!product) {
      return res.status(404).send({ message: 'Product not found' });
    }
    res.send(product);
  })
);

/** Copy only whitelisted equipment fields from the request body. */
function parseProductFields(body) {
  const source = body && typeof body === 'object' ? body : {};
  const update = {};

  const textFields = [
    'name',
    'category',
    'brand',
    'model',
    'location',
    'description',
    'rentalTerms',
    'image',
    'condition',
  ];

  for (const field of textFields) {
    if (source[field] !== undefined) {
      update[field] = String(source[field] ?? '').trim();
    }
  }

  if (source.rentalType !== undefined) {
    update.rentalType = normalizeRentalType(source.rentalType);
  }

  if (source.price !== undefined) {
    const price = Number(source.price);
    if (!Number.isFinite(price) || price <= 0) {
      return { error: 'Rental price must be greater than zero.' };
    }
    update.price = price;
  }

  if (source.quantity !== undefined) {
    const quantity = Math.floor(Number(source.quantity));
    if (!Number.isFinite(quantity) || quantity < 0) {
      return { error: 'Available quantity must be zero or more.' };
    }
    update.quantity = quantity;
  }

  return { update };
}

app.post(
  '/products',
  verifyToken,
  verifyOwner,
  upload.none(),
  asyncHandler(async (req, res) => {
    const parsed = parseProductFields(req.body);
    if (parsed.error) {
      return res.status(400).send({ message: parsed.error });
    }

    const fields = parsed.update;
    if (!fields.name) {
      return res.status(400).send({ message: 'Equipment name is required.' });
    }
    if (!(fields.price > 12)) {
      return res.status(400).send({ message: 'Rental price must be greater than zero.' });
    }

    const quantity = fields.quantity ?? 1;
    if (quantity < 1) {
      return res.status(400).send({ message: 'Available quantity must be at least 1.' });
    }

    const now = new Date();
    const product = {
      ...fields,
      name: fields.name,
      category: fields.category || 'Other',
      price: fields.price,
      quantity,
      rentalType: fields.rentalType || 'Daily',
      condition: fields.condition || 'Good',
      image: fields.image || '',
      // Ownership and approval are always controlled by the server.
      ownerid: req.user._id.toString(),
      owner: `${req.user.name ?? 'Owner'}${req.user.email ? `, ${req.user.email}` : ''}`,
      status: 'Pending',
      createdAt: now,
      updatedAt: now,
    };

    const result = await products.insertOne(product);
    res.status(201).send({ success: true, insertedId: result.insertedId });
  })
);

app.patch(
  '/products/:id',
  verifyToken,
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: 'Invalid product id' });
    }

    const product = await products.findOne({ _id: new ObjectId(id) });
    if (!product) {
      return res.status(404).send({ message: 'Product not found' });
    }

    const role = normalizeUserRole(req.user.role);
    const isAdmin = role === 'Admin';
    const isOwner =
      role === 'Owner' && String(product.ownerid ?? '') === req.user._id.toString();

    if (!isAdmin && !isOwner) {
      return res.status(403).send({ message: 'You are not allowed to edit this listing' });
    }

    const parsed = parseProductFields(req.body);
    if (parsed.error) {
      return res.status(400).send({ message: parsed.error });
    }

    if (parsed.update.name !== undefined && !parsed.update.name) {
      return res.status(400).send({ message: 'Equipment name is required.' });
    }

    if (Object.keys(parsed.update).length === 0) {
      return res.send({ success: true, product });
    }

    await products.updateOne(
      { _id: new ObjectId(id) },
      { $set: { ...parsed.update, updatedAt: new Date() } }
    );

    const updated = await products.findOne({ _id: new ObjectId(id) });
    res.send({ success: true, product: updated });
  })
);

app.patch(
  '/products/:id/status',
  verifyToken,
  verifyAdmin,
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: 'Invalid product id' });
    }

    const status = matchProductStatus(req.body?.status);
    if (!status) {
      return res.status(400).send({
        message: 'Status must be Pending, Approved or Rejected',
      });
    }

    const result = await products.updateOne(
      { _id: new ObjectId(id) },
      { $set: { status, updatedAt: new Date() } }
    );

    if (!result.matchedCount) {
      return res.status(404).send({ message: 'Product not found' });
    }

    const product = await products.findOne({ _id: new ObjectId(id) });
    res.send({ success: true, product });
  })
);

app.delete(
  '/products/:id',
  verifyToken,
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: 'Invalid product id' });
    }

    const product = await products.findOne({ _id: new ObjectId(id) });
    if (!product) {
      return res.status(404).send({ message: 'Product not found' });
    }

    const role = normalizeUserRole(req.user.role);
    const isAdmin = role === 'Admin';
    const isOwner =
      role === 'Owner' && String(product.ownerid ?? '') === req.user._id.toString();

    if (!isAdmin && !isOwner) {
      return res.status(403).send({ message: 'You are not allowed to delete this listing' });
    }

    const result = await products.deleteOne({ _id: new ObjectId(id) });
    await favorites.deleteMany({ productId: id });

    res.send({ success: result.deletedCount > 0, deletedCount: result.deletedCount });
  })
);

// ---------------------------------------------------------------------------
// Rentals
// ---------------------------------------------------------------------------

/** Price a rental from the product stored in MongoDB, not from the request. */
function quoteRental(product, startDate, endDate, quantity) {
  const rentalType = normalizeRentalType(product.rentalType);
  const start = new Date(`${startDate}T00:00:00.000Z`);
  const end = new Date(`${endDate}T00:00:00.000Z`);
  const days = Math.round((end.getTime() - start.getTime()) / 86_400_000) + 1;
  const units = Math.max(1, Math.ceil(days / RENTAL_UNIT_DAYS[rentalType]));
  const rate = readNumber(product.price);
  const subtotal = rate * units * quantity;
  const fee = Math.round(subtotal * 0.05);

  return { rentalType, days, units, rate, subtotal, fee, total: subtotal + fee };
}

app.get(
  '/rentals',
  verifyToken,
  asyncHandler(async (req, res) => {
    const query = {};
    const filters = ['userId', 'productId', 'ownerid', 'status', 'paymentStatus'];

    for (const key of filters) {
      if (req.query[key]) {
        query[key] = String(req.query[key]);
      }
    }

    const role = normalizeUserRole(req.user.role);
    const selfId = req.user._id.toString();

    if (role === 'Admin') {
      // Admins can see every rental and optionally narrow with query filters.
    } else if (role === 'Owner') {
      // Owners only ever see bookings for their own equipment.
      query.ownerid = selfId;
    } else {
      // Customers only ever see their own rental applications.
      query.userId = selfId;
    }

    const result = await rentals.find(query).sort({ createdAt: -1 }).toArray();
    res.send(result);
  })
);

app.post(
  '/rentals',
  verifyToken,
  verifyRenter,
  asyncHandler(async (req, res) => {
    const body = req.body ?? {};
    const {
      productId,
      startDate,
      endDate,
      contactNumber,
      deliveryAddress,
      notes,
    } = body;
    const quantity = Math.max(1, Math.floor(readNumber(body.quantity, 1)));

    if (
      !productId ||
      !startDate ||
      !endDate ||
      !contactNumber ||
      !deliveryAddress
    ) {
      return res.status(400).send({
        success: false,
        message: 'Missing required rental fields.',
      });
    }

    if (!ObjectId.isValid(productId)) {
      return res.status(400).send({
        success: false,
        message: 'Invalid product id.',
      });
    }

    const start = new Date(`${startDate}T00:00:00.000Z`);
    const end = new Date(`${endDate}T00:00:00.000Z`);

    if (
      Number.isNaN(start.getTime()) ||
      Number.isNaN(end.getTime()) ||
      end < start
    ) {
      return res.status(400).send({
        success: false,
        message: 'Invalid rental dates.',
      });
    }

    const product = await products.findOne({ _id: new ObjectId(productId) });

    if (!product) {
      return res.status(404).send({
        success: false,
        message: 'Product not found.',
      });
    }

    if (product.status && matchProductStatus(product.status) !== 'Approved') {
      return res.status(400).send({
        success: false,
        message: 'This equipment is not available for booking.',
      });
    }

    const availableQuantity = readNumber(product.quantity, 0);
    if (availableQuantity < 1) {
      return res.status(400).send({
        success: false,
        message: 'This equipment is currently out of stock.',
      });
    }

    if (quantity > availableQuantity) {
      return res.status(400).send({
        success: false,
        message: `Only ${availableQuantity} unit(s) are available.`,
      });
    }

    const overlapping = await rentals
      .find({
        productId: String(productId),
        status: { $in: ['pending', 'confirmed'] },
        startDate: { $lte: String(endDate) },
        endDate: { $gte: String(startDate) },
      })
      .toArray();

    const reservedQuantity = overlapping.reduce(
      (sum, rental) => sum + Math.max(1, readNumber(rental.quantity, 1)),
      0
    );

    if (reservedQuantity + quantity > availableQuantity) {
      return res.status(400).send({
        success: false,
        message: 'Not enough units are available for those dates.',
      });
    }

    const quote = quoteRental(product, startDate, endDate, quantity);
    const selfId = req.user._id.toString();
    const rental = {
      // Customer identity always comes from the verified token.
      userId: selfId,
      userName: req.user.name ?? '',
      userEmail: req.user.email ?? '',
      productId: String(productId),
      productName: product.name ?? '',
      owner: product.owner ?? '',
      ownerid: product.ownerid ? String(product.ownerid) : null,
      rentalType: quote.rentalType,
      startDate: String(startDate),
      endDate: String(endDate),
      days: quote.days,
      units: quote.units,
      quantity,
      rate: quote.rate,
      subtotal: quote.subtotal,
      fee: quote.fee,
      total: quote.total,
      contactNumber: String(contactNumber).trim(),
      deliveryAddress: String(deliveryAddress).trim(),
      notes: notes ? String(notes).trim() : '',
      status: 'pending',
      paymentStatus: 'unpaid',
      createdAt: new Date(),
      updatedAt: new Date(),
    };

    const result = await rentals.insertOne(rental);
    res.status(201).send({
      success: true,
      rentalId: result.insertedId,
      rental,
    });
  })
);

app.patch(
  '/rentals/:id',
  verifyToken,
  verifyAdmin,
  asyncHandler(async (req, res) => {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) {
      return res.status(400).send({ message: 'Invalid rental id' });
    }

    const update = {};

    if (req.body?.status !== undefined) {
      const status = String(req.body.status).toLowerCase();
      if (!RENTAL_STATUSES.includes(status)) {
        return res.status(400).send({
          message: 'Rental status must be pending, confirmed, completed, cancelled or rejected',
        });
      }
      update.status = status;
    }

    if (req.body?.paymentStatus !== undefined) {
      const paymentStatus = String(req.body.paymentStatus).toLowerCase();
      if (!PAYMENT_STATUSES.includes(paymentStatus)) {
        return res.status(400).send({
          message: 'Payment status must be unpaid, paid or refunded',
        });
      }
      update.paymentStatus = paymentStatus;
    }

    if (Object.keys(update).length === 0) {
      return res.status(400).send({ message: 'No rental fields to update' });
    }

    const result = await rentals.updateOne(
      { _id: new ObjectId(id) },
      { $set: { ...update, updatedAt: new Date() } }
    );

    if (!result.matchedCount) {
      return res.status(404).send({ message: 'Rental not found' });
    }

    const rental = await rentals.findOne({ _id: new ObjectId(id) });
    res.send({ success: true, rental });
  })
);

// ---------------------------------------------------------------------------
// Favorites (Customer)
// ---------------------------------------------------------------------------

app.get(
  '/favorites',
  verifyToken,
  verifyCustomer,
  asyncHandler(async (req, res) => {
    const userId = req.user._id.toString();
    const items = await favorites.find({ userId }).sort({ createdAt: -1 }).toArray();

    const productIds = [
      ...new Set(
        items
          .map((item) => String(item.productId))
          .filter((productId) => ObjectId.isValid(productId))
      ),
    ];

    const productDocs =
      productIds.length > 0
        ? await products
            .find({ _id: { $in: productIds.map((id) => new ObjectId(id)) } })
            .toArray()
        : [];

    const productsById = new Map(
      productDocs.map((product) => [product._id.toString(), product])
    );

    res.send(
      items.map((item) => ({
        ...item,
        productId: String(item.productId),
        product: productsById.get(String(item.productId)) ?? null,
      }))
    );
  })
);

app.post(
  '/favorites',
  verifyToken,
  verifyCustomer,
  asyncHandler(async (req, res) => {
    const productId = String(req.body?.productId ?? '').trim();

    if (!ObjectId.isValid(productId)) {
      return res.status(400).send({ success: false, message: 'Invalid product id' });
    }

    const product = await products.findOne({ _id: new ObjectId(productId) });
    if (!product) {
      return res.status(404).send({ success: false, message: 'Product not found' });
    }

    const userId = req.user._id.toString();
    const existing = await favorites.findOne({ userId, productId });

    if (existing) {
      return res.send({ success: true, favorite: true, alreadyExists: true });
    }

    await favorites.insertOne({ userId, productId, createdAt: new Date() });
    res.status(201).send({ success: true, favorite: true });
  })
);

app.delete(
  '/favorites/:productId',
  verifyToken,
  verifyCustomer,
  asyncHandler(async (req, res) => {
    const productId = String(req.params.productId ?? '').trim();
    if (!productId) {
      return res.status(400).send({ success: false, message: 'Invalid product id' });
    }

    const userId = req.user._id.toString();
    const result = await favorites.deleteOne({ userId, productId });
    res.send({ success: true, deletedCount: result.deletedCount });
  })
);

// ---------------------------------------------------------------------------
// Analytics
// ---------------------------------------------------------------------------

function toMonthKey(value) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) return '';
  return `${date.getUTCFullYear()}-${String(date.getUTCMonth() + 1).padStart(2, '0')}`;
}

function toMonthLabel(key) {
  const [year, month] = key.split('-').map(Number);
  const date = new Date(Date.UTC(year, month - 1, 1));
  const monthName = date.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' });
  return `${monthName} ${String(year).slice(-2)}`;
}

app.get(
  '/analytics/admin',
  verifyToken,
  verifyAdmin,
  asyncHandler(async (req, res) => {
    const [
      totalUsers,
      totalEquipment,
      totalBookings,
      pendingApprovals,
      completedRentals,
      totalPayments,
      rentalDocs,
    ] = await Promise.all([
      users.countDocuments(),
      products.countDocuments(),
      rentals.countDocuments(),
      products.countDocuments({ status: { $regex: '^Pending$', $options: 'i' } }),
      rentals.countDocuments({ status: { $regex: '^completed$', $options: 'i' } }),
      payments.countDocuments(),
      rentals
        .find({}, { projection: { createdAt: 1, total: 1, paymentStatus: 1 } })
        .toArray(),
    ]);

    const monthlyMap = new Map();
    let totalRevenue = 0;

    for (const rental of rentalDocs) {
      const key = toMonthKey(rental.createdAt);
      if (key) {
        if (!monthlyMap.has(key)) {
          monthlyMap.set(key, { month: key, label: toMonthLabel(key), bookings: 0, revenue: 0 });
        }
        monthlyMap.get(key).bookings += 1;
      }

      if (String(rental.paymentStatus ?? '').toLowerCase() === 'paid') {
        const amount = readNumber(rental.total, 0);
        totalRevenue += amount;
        if (key) {
          monthlyMap.get(key).revenue += amount;
        }
      }
    }

    const monthlyBookings = Array.from(monthlyMap.values()).sort((a, b) =>
      a.month.localeCompare(b.month)
    );

    res.send({
      totalUsers,
      totalEquipment,
      totalBookings,
      pendingApprovals,
      completedRentals,
      totalRevenue,
      totalPayments,
      monthlyBookings,
    });
  })
);

app.get(
  '/analytics/owner',
  verifyToken,
  verifyOwner,
  asyncHandler(async (req, res) => {
    const ownerId = req.user._id.toString();

    const [totalEquipment, pendingEquipment, ownerRentals] = await Promise.all([
      products.countDocuments({ ownerid: ownerId }),
      products.countDocuments({
        ownerid: ownerId,
        status: { $regex: '^Pending$', $options: 'i' },
      }),
      rentals.find({ ownerid: ownerId }).toArray(),
    ]);

    const monthlyMap = new Map();
    let totalEarnings = 0;

    for (const rental of ownerRentals) {
      if (String(rental.paymentStatus ?? '').toLowerCase() !== 'paid') {
        continue;
      }

      const amount = readNumber(rental.total, 0);
      totalEarnings += amount;

      const key = toMonthKey(rental.createdAt);
      if (!key) continue;

      if (!monthlyMap.has(key)) {
        monthlyMap.set(key, { month: key, label: toMonthLabel(key), bookings: 0, earnings: 0 });
      }

      const point = monthlyMap.get(key);
      point.bookings += 1;
      point.earnings += amount;
    }

    const monthlyEarnings = Array.from(monthlyMap.values()).sort((a, b) =>
      a.month.localeCompare(b.month)
    );

    res.send({
      totalEquipment,
      pendingEquipment,
      totalBookings: ownerRentals.length,
      completedRentals: ownerRentals.filter(
        (rental) => String(rental.status ?? '').toLowerCase() === 'completed'
      ).length,
      totalEarnings,
      monthlyEarnings,
    });
  })
);

// ---------------------------------------------------------------------------
// Payments (Stripe verification)
// ---------------------------------------------------------------------------

app.post(
  '/payments/checkout-verify',
  asyncHandler(async (req, res) => {
    const { sessionId } = req.body ?? {};

    if (!sessionId || typeof sessionId !== 'string') {
      return res.status(400).send({ success: false, message: 'Missing sessionId' });
    }

    let checkoutSession;
    try {
      checkoutSession = await stripe.checkout.sessions.retrieve(sessionId);
    } catch (error) {
      console.error('Failed to retrieve Stripe checkout session:', error);
      return res
        .status(400)
        .send({ success: false, message: 'Invalid or expired checkout session.' });
    }

    const {
      status,
      payment_status,
      customer_email,
      customer_details,
      metadata = {},
      payment_intent,
      amount_total,
      currency,
    } = checkoutSession;

    if (status !== 'complete' || payment_status !== 'paid') {
      return res
        .status(400)
        .send({ success: false, message: 'Payment not completed or not paid' });
    }

    const existingPayment = await payments.findOne({ sessionId });
    if (existingPayment) {
      return res.send({
        success: true,
        alreadyRecorded: true,
        message: 'Payment already recorded',
        payment: existingPayment,
      });
    }

    const rentalId = metadata.rentalId ? String(metadata.rentalId) : '';
    if (!rentalId || !ObjectId.isValid(rentalId)) {
      return res.status(400).send({
        success: false,
        message: 'Payment metadata is missing a valid rental reference.',
      });
    }

    const rentalObjectId = new ObjectId(rentalId);
    const rental = await rentals.findOne({ _id: rentalObjectId });
    if (!rental) {
      return res
        .status(404)
        .send({ success: false, message: 'Rental not found for this payment.' });
    }

    if (metadata.userId && String(metadata.userId) !== String(rental.userId)) {
      return res.status(400).send({
        success: false,
        message: 'Payment user does not match the rental owner account.',
      });
    }

    const amount =
      typeof amount_total === 'number'
        ? amount_total / 100
        : readNumber(rental.total, 0);

    const payment = {
      sessionId,
      status,
      payment_status,
      customer_email: customer_details?.email || customer_email || null,
      userId: metadata.userId ? String(metadata.userId) : String(rental.userId ?? ''),
      rentalId,
      equipmentId: metadata.equipmentId
        ? String(metadata.equipmentId)
        : rental.productId
          ? String(rental.productId)
          : null,
      amount,
      currency: typeof currency === 'string' ? currency : 'bdt',
      payment_date: new Date(),
      payment_intent:
        typeof payment_intent === 'string'
          ? payment_intent
          : payment_intent?.id ?? null,
      createdAt: new Date(),
    };

    const insertResult = await payments.updateOne(
      { sessionId },
      { $setOnInsert: payment },
      { upsert: true }
    );

    if (!insertResult.upsertedCount) {
      const recorded = await payments.findOne({ sessionId });
      return res.send({
        success: true,
        alreadyRecorded: true,
        message: 'Payment already recorded',
        payment: recorded,
      });
    }

    await rentals.updateOne(
      { _id: rentalObjectId },
      {
        $set: {
          paymentStatus: 'paid',
          status: 'confirmed',
          updatedAt: new Date(),
        },
      }
    );

    res.send({
      success: true,
      alreadyRecorded: false,
      payment,
      result: { insertedId: insertResult.upsertedId },
    });
  })
);

// Final error handler for async routes.
app.use((error, req, res, next) => {
  console.error('API error:', error);
  if (res.headersSent) {
    return next(error);
  }
  res.status(500).send({ message: 'Internal server error' });
});

app.listen(port, () => {
  console.log(`Example app listening on port ${port}`);
});