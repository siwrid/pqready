// Nightly partner export (deliberately vulnerable demo code)
const crypto = require("node:crypto");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });

function encryptBatch(key, iv, data) {
  const cipher = crypto.createCipheriv("des-ede3-cbc", key, iv);
  return Buffer.concat([cipher.update(data), cipher.final()]);
}

function checksum(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

module.exports = { encryptBatch, checksum, publicKey, privateKey };
