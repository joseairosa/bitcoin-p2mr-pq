// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_KEY_IO_H
#define BITCOIN_KEY_IO_H

#include <addresstype.h>
#include <chainparams.h>
#include <key.h>
#include <pubkey.h>
#include <script/shrincs_derivation.h>

#include <optional>
#include <string>

CKey DecodeSecret(const std::string& str);
std::string EncodeSecret(const CKey& key);

CExtKey DecodeExtKey(const std::string& str);
std::string EncodeExtKey(const CExtKey& extkey);
CExtPubKey DecodeExtPubKey(const std::string& str);
std::string EncodeExtPubKey(const CExtPubKey& extpubkey);

/** SHRINCS extended private keys (doc/p2mr-wallet/shrincs-derivation.md): "sprv" on mainnet,
 *  "tspr" on every test network. DecodeShrincsExtKey() accepts only the current network's
 *  version and a node that follows every rule of the draft. */
std::optional<shrincs_hd::ExtKey> DecodeShrincsExtKey(const std::string& str);
std::string EncodeShrincsExtKey(const shrincs_hd::ExtKey& key);
/** Whether str is a Base58Check string of 78 bytes with the SHRINCS version of any network.
 *  Only the length and version are checked, so that a parser can name the key type. */
bool IsShrincsExtKeyString(const std::string& str);

std::string EncodeDestination(const CTxDestination& dest);
CTxDestination DecodeDestination(const std::string& str);
CTxDestination DecodeDestination(const std::string& str, std::string& error_msg, std::vector<int>* error_locations = nullptr);
bool IsValidDestinationString(const std::string& str);
bool IsValidDestinationString(const std::string& str, const CChainParams& params);

#endif // BITCOIN_KEY_IO_H
