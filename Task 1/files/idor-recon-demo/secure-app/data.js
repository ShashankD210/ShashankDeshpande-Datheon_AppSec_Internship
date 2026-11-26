const { v4: uuidv4 } = require("uuid");

// Same mock records as the vulnerable app, for a like-for-like comparison.
// Each record now also carries a non-guessable `publicId`, generated with
// the `uuid` package. This is DEFENSE IN DEPTH ONLY — see api/v2 in
// server.js and docs/LESSONS_LEARNED.md for why this does not replace
// authorization.
const records = [
  {
    userId: 101,
    appId: "DT-2026-001",
    publicId: uuidv4(),
    name: "Asha Mehta",
    email: "asha.mehta@example.com",
    phone: "+91-98xxxxxx01",
    address: "12 Marine Drive, Mumbai",
    ssnLike: "GOV-ID-5551"
  },
  {
    userId: 104,
    appId: "DT-2026-002",
    publicId: uuidv4(),
    name: "Rahul Verma",
    email: "rahul.verma@example.com",
    phone: "+91-98xxxxxx04",
    address: "45 Koregaon Park, Pune",
    ssnLike: "GOV-ID-5552"
  },
  {
    userId: 105,
    appId: "DT-2026-003",
    publicId: uuidv4(),
    name: "Priya Nair",
    email: "priya.nair@example.com",
    phone: "+91-98xxxxxx05",
    address: "9 MG Road, Bengaluru",
    ssnLike: "GOV-ID-5553"
  }
];

// Toy session store: token -> the userId that token belongs to.
// A real app would use signed JWTs or server-side sessions instead.
const sessions = {
  "token-101": 101,
  "token-104": 104,
  "token-105": 105
};

module.exports = { records, sessions };
