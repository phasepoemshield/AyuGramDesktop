// This is the source code of AyuGram for Desktop.
//
// Real-time E2E-encrypted sync client compatible with AyuGram-iOS
// (ayugram-voip.vil55tim.workers.dev/sync/).
#include "ayu/ayu_realtime_sync.h"

#include "api/api_common.h"
#include "apiwrap.h"
#include "ayu/libs/json.hpp"
#include "base/timer.h"
#include "core/application.h"
#include "data/data_forum_topic.h"
#include "data/data_peer.h"
#include "data/data_replies_list.h"
#include "data/data_session.h"
#include "data/data_user.h"
#include "history/history.h"
#include "history/history_item.h"
#include "main/main_account.h"
#include "main/main_domain.h"
#include "main/main_session.h"
#include "window/notifications_manager.h"

#include <QtCore/QByteArray>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QPointer>
#include <QtCore/QUrl>
#include <QtCore/QUrlQuery>
#include <QtNetwork/QNetworkAccessManager>
#include <QtNetwork/QNetworkReply>
#include <QtNetwork/QNetworkRequest>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <array>
#include <deque>
#include <fstream>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace AyuRealTimeSync {
namespace {

using json = nlohmann::json;

constexpr auto kRelayBase = "https://ayugram-voip.vil55tim.workers.dev";
constexpr auto kPairPrefix = "#ayu_sync_pair:";
constexpr auto kPollIntervalMs = crl::time(2000);
constexpr auto kPairVerifyIntervalMs = crl::time(120000);
constexpr auto kMaxPendingEvents = size_t(64);
constexpr auto kMaxStoredFloors = size_t(2000);

int gApplyingRemoteDepth = 0;

struct LocalReadFloor {
	int32 maxMessageId = 0;
	bool clearUnread = false;
};

struct PendingOutgoingEvent {
	std::string room;
	std::string sender;
	std::string kind;
	std::string ciphertext;
};

struct PendingUnpairedEvent {
	std::string kind;
	json payload;
};

struct FloorKey {
	uint64 accountId = 0;
	int64 postboxPeerId = 0;
	int64 threadId = 0;

	auto operator<=>(const FloorKey &) const = default;
};

struct AccountSyncState {
	uint64 accountId = 0;
	std::string secret;
	std::string deviceId;
	std::unordered_map<std::string, int64> lastSeqByRoom;
	bool pairingInFlight = false;
	bool catchUpInFlight = false;
	bool needsAnotherCatchUp = false;
	bool retriedEmptyPair = false;
	crl::time lastPairAttemptAt = 0;
	crl::time lastPairVerifyAt = 0;
	std::deque<PendingOutgoingEvent> pendingOutgoing;
	std::deque<PendingUnpairedEvent> pendingUnpaired;
};

// Postbox PeerId encoding (matches submodules/Postbox/Sources/Peer.swift):
// bits [0..31]:  bare id low 32 bits
// bits [32..34]: namespace (0 = CloudUser, 1 = CloudGroup, 2 = CloudChannel)
// bits [35..63]: bare id high 29 bits
[[nodiscard]] std::optional<int64> postboxPeerIdFromDesktop(PeerId peerId) {
	uint64 ns = 0;
	uint64 bare = 0;
	if (peerIsUser(peerId)) {
		ns = 0;
		bare = peerToUser(peerId).bare;
	} else if (peerIsChat(peerId)) {
		ns = 1;
		bare = peerToChat(peerId).bare;
	} else if (peerIsChannel(peerId)) {
		ns = 2;
		bare = peerToChannel(peerId).bare;
	} else {
		return std::nullopt;
	}
	const uint64 low = bare & 0xFFFFFFFFULL;
	const uint64 high = (bare >> 32) & 0x1FFFFFFFULL;
	const uint64 packed = (high << 35) | ((ns & 0x7ULL) << 32) | low;
	return static_cast<int64>(packed);
}

[[nodiscard]] PeerId desktopPeerIdFromPostbox(int64 raw) {
	const uint64 data = static_cast<uint64>(raw);
	const uint64 ns = (data >> 32) & 0x7ULL;
	const uint64 bare = ((data >> 35) << 32) | (data & 0xFFFFFFFFULL);
	if (bare == 0) {
		return PeerId(0);
	}
	if (ns == 0) {
		return peerFromUser(UserId(bare));
	} else if (ns == 1) {
		return peerFromChat(ChatId(bare));
	} else if (ns == 2) {
		return peerFromChannel(ChannelId(bare));
	}
	return PeerId(0);
}

[[nodiscard]] std::string base64UrlEncode(const uint8_t *data, size_t len) {
	QByteArray raw(reinterpret_cast<const char*>(data), int(len));
	QByteArray encoded = raw.toBase64(
		QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
	return encoded.toStdString();
}

[[nodiscard]] std::optional<std::vector<uint8_t>> base64UrlDecode(
		const std::string &token) {
	QByteArray input(token.data(), int(token.size()));
	input.replace('-', '+');
	input.replace('_', '/');
	while (input.size() % 4 != 0) {
		input.append('=');
	}
	const QByteArray decoded = QByteArray::fromBase64(input);
	if (decoded.isEmpty() && !token.empty()) {
		return std::nullopt;
	}
	return std::vector<uint8_t>(
		reinterpret_cast<const uint8_t*>(decoded.constData()),
		reinterpret_cast<const uint8_t*>(decoded.constData()) + decoded.size());
}

[[nodiscard]] std::array<uint8_t, SHA256_DIGEST_LENGTH> sha256Bytes(
		const std::string &input) {
	std::array<uint8_t, SHA256_DIGEST_LENGTH> digest{};
	SHA256(
		reinterpret_cast<const unsigned char*>(input.data()),
		input.size(),
		digest.data());
	return digest;
}

[[nodiscard]] std::string toLowerHex(const uint8_t *bytes, size_t len) {
	static constexpr char kHex[] = "0123456789abcdef";
	std::string out;
	out.reserve(len * 2);
	for (size_t i = 0; i < len; ++i) {
		out.push_back(kHex[(bytes[i] >> 4) & 0x0F]);
		out.push_back(kHex[bytes[i] & 0x0F]);
	}
	return out;
}

[[nodiscard]] std::string roomIdForSecret(const std::string &secret) {
	const auto digest = sha256Bytes("ayu-sync-room-v1:" + secret);
	return toLowerHex(digest.data(), digest.size());
}

[[nodiscard]] std::array<uint8_t, 32> symmetricKeyForSecret(
		const std::string &secret) {
	return sha256Bytes("ayu-sync-aes-v1:" + secret);
}

[[nodiscard]] std::optional<std::string> encryptPayload(
		const json &payload,
		const std::string &secret) {
	const std::string plain = payload.dump();
	const auto key = symmetricKeyForSecret(secret);

	std::array<uint8_t, 12> nonce{};
	if (RAND_bytes(nonce.data(), int(nonce.size())) != 1) {
		return std::nullopt;
	}

	std::vector<uint8_t> combined(12 + plain.size() + 16);
	std::copy(nonce.begin(), nonce.end(), combined.begin());

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) {
		return std::nullopt;
	}
	int outLen = 0;
	int finalLen = 0;
	bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
		&& EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, int(nonce.size()), nullptr) == 1
		&& EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) == 1
		&& EVP_EncryptUpdate(
			ctx,
			combined.data() + 12,
			&outLen,
			reinterpret_cast<const unsigned char*>(plain.data()),
			int(plain.size())) == 1
		&& EVP_EncryptFinal_ex(ctx, combined.data() + 12 + outLen, &finalLen) == 1
		&& EVP_CIPHER_CTX_ctrl(
			ctx,
			EVP_CTRL_GCM_GET_TAG,
			16,
			combined.data() + 12 + outLen + finalLen) == 1;
	EVP_CIPHER_CTX_free(ctx);

	if (!ok) {
		return std::nullopt;
	}
	combined.resize(12 + size_t(outLen + finalLen) + 16);
	return base64UrlEncode(combined.data(), combined.size());
}

[[nodiscard]] std::optional<json> decryptPayload(
		const std::string &token,
		const std::string &secret) {
	const auto combined = base64UrlDecode(token);
	if (!combined || combined->size() < 28) {
		return std::nullopt;
	}
	const auto key = symmetricKeyForSecret(secret);
	const uint8_t *nonce = combined->data();
	const uint8_t *ciphertext = combined->data() + 12;
	const size_t cipherLen = combined->size() - 28;
	std::array<uint8_t, 16> tag{};
	std::copy(combined->end() - 16, combined->end(), tag.begin());

	std::vector<uint8_t> plain(cipherLen + 1);
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	if (!ctx) {
		return std::nullopt;
	}
	int outLen = 0;
	int finalLen = 0;
	bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
		&& EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1
		&& EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1
		&& (cipherLen == 0 || EVP_DecryptUpdate(
			ctx,
			plain.data(),
			&outLen,
			ciphertext,
			int(cipherLen)) == 1)
		&& EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag.data()) == 1
		&& EVP_DecryptFinal_ex(ctx, plain.data() + outLen, &finalLen) == 1;
	EVP_CIPHER_CTX_free(ctx);

	if (!ok) {
		return std::nullopt;
	}
	const size_t totalLen = size_t(outLen + finalLen);
	try {
		return json::parse(plain.data(), plain.data() + totalLen);
	} catch (...) {
		return std::nullopt;
	}
}

[[nodiscard]] std::optional<std::string> extractPairKey(const std::string &text) {
	const auto pos = text.find(kPairPrefix);
	if (pos == std::string::npos) {
		return std::nullopt;
	}
	size_t start = pos + std::char_traits<char>::length(kPairPrefix);
	size_t end = start;
	while (end < text.size()) {
		const unsigned char c = static_cast<unsigned char>(text[end]);
		if ((c >= 'a' && c <= 'z')
			|| (c >= 'A' && c <= 'Z')
			|| (c >= '0' && c <= '9')
			|| c == '-'
			|| c == '_') {
			++end;
		} else {
			break;
		}
	}
	if (end - start < 24) {
		return std::nullopt;
	}
	return text.substr(start, end - start);
}

[[nodiscard]] std::string generateDeviceId() {
	std::array<uint8_t, 8> bytes{};
	if (RAND_bytes(bytes.data(), int(bytes.size())) != 1) {
		return "mac-desktop-fallback";
	}
	return "mac-" + toLowerHex(bytes.data(), bytes.size());
}

[[nodiscard]] std::string generateSecretKey() {
	std::array<uint8_t, 32> bytes{};
	RAND_bytes(bytes.data(), int(bytes.size()));
	return base64UrlEncode(bytes.data(), bytes.size());
}

class SyncManager {
public:
	static SyncManager &instance() {
		static SyncManager manager;
		return manager;
	}

	void initialize() {
		if (_initialized) {
			return;
		}
		_initialized = true;
		loadState();
		_network = std::make_unique<QNetworkAccessManager>();
		_pollTimer.setCallback([this] { tick(); });
		_saveTimer.setCallback([this] { saveState(); });
		_pollTimer.callEach(kPollIntervalMs);
	}

	void recordLocalRead(
			not_null<Main::Session*> session,
			PeerId peerId,
			MsgId maxMessageId,
			MsgId threadId,
			bool clearUnread) {
		if (isApplyingRemote() || !peerId || !IsServerMsgId(maxMessageId)) {
			return;
		}
		const auto maxIdClamped = std::clamp<int64>(
			maxMessageId.bare,
			1,
			std::numeric_limits<int32>::max());
		const auto postboxPeer = postboxPeerIdFromDesktop(peerId);
		if (!postboxPeer) {
			return;
		}
		const auto accountId = session->userId().bare;
		setLocalFloor(
			accountId,
			*postboxPeer,
			int64(threadId.bare),
			int32(maxIdClamped),
			clearUnread);

		json payload = {
			{"type", "read"},
			{"peerId", *postboxPeer},
			{"maxMessageId", maxIdClamped},
			{"namespace", 0},
			{"clearUnread", clearUnread},
		};
		if (IsServerMsgId(threadId)) {
			payload["threadId"] = int64(threadId.bare);
		}
		publishEvent(session, "read", payload);
	}

	void recordLocalUnreadMark(
			not_null<Main::Session*> session,
			PeerId peerId,
			MsgId threadId) {
		if (isApplyingRemote() || !peerId) {
			return;
		}
		const auto postboxPeer = postboxPeerIdFromDesktop(peerId);
		if (!postboxPeer) {
			return;
		}
		const auto accountId = session->userId().bare;
		clearLocalFloor(accountId, *postboxPeer, int64(threadId.bare));

		json payload = {
			{"type", "unreadMark"},
			{"peerId", *postboxPeer},
			{"namespace", 0},
		};
		if (threadId > 0) {
			payload["threadId"] = int64(threadId.bare);
		}
		publishEvent(session, "unreadMark", payload);
	}

	void reconcileDialogReadState(
			not_null<Main::Session*> session,
			PeerId peerId,
			MsgId topMessageId,
			int &unreadCount,
			MsgId &maxInboxRead,
			bool &unreadMark) {
		const auto postboxPeer = postboxPeerIdFromDesktop(peerId);
		if (!postboxPeer) {
			return;
		}
		const auto accountId = session->userId().bare;
		const auto key = FloorKey{accountId, *postboxPeer, 0};
		const auto it = _floors.find(key);
		if (it == _floors.end()) {
			return;
		}
		const auto floor = it->second;
		const bool hasServerUnread = (unreadCount > 0) || unreadMark;
		if (!hasServerUnread) {
			_floors.erase(it);
			scheduleSave();
			return;
		}
		const int32 serverRead = int32(maxInboxRead.bare);
		const int32 serverTop = int32(topMessageId.bare);
		const bool covers = (floor.maxMessageId > serverRead)
			|| (floor.clearUnread
				&& floor.maxMessageId >= serverRead
				&& (unreadMark || (unreadCount > 0 && serverTop <= floor.maxMessageId)));
		if (!covers) {
			if (serverRead > floor.maxMessageId && !unreadMark) {
				_floors.erase(it);
				scheduleSave();
			}
			return;
		}
		const MsgId reconciledRead = std::max(maxInboxRead, MsgId(floor.maxMessageId));
		maxInboxRead = reconciledRead;
		if (serverTop <= int32(reconciledRead.bare)) {
			if (floor.clearUnread) {
				unreadCount = 0;
				unreadMark = false;
			}
		} else {
			if (const auto history = session->data().historyLoaded(peerId)) {
				if (const auto still = history->countStillUnreadLocal(reconciledRead)) {
					unreadCount = std::min(unreadCount, std::max(0, *still));
				}
			}
			if (floor.clearUnread) {
				unreadMark = false;
			}
		}
	}

	void reconcileThreadReadState(
			not_null<Main::Session*> session,
			PeerId peerId,
			MsgId threadId,
			MsgId topMessageId,
			int &unreadCount,
			MsgId &maxInboxRead) {
		const auto postboxPeer = postboxPeerIdFromDesktop(peerId);
		if (!postboxPeer || threadId <= 0) {
			return;
		}
		const auto accountId = session->userId().bare;
		const auto key = FloorKey{accountId, *postboxPeer, int64(threadId.bare)};
		const auto it = _floors.find(key);
		if (it == _floors.end()) {
			return;
		}
		const auto floor = it->second;
		if (unreadCount <= 0) {
			_floors.erase(it);
			scheduleSave();
			return;
		}
		const int32 serverRead = int32(maxInboxRead.bare);
		const int32 serverTop = int32(topMessageId.bare);
		const bool covers = (floor.maxMessageId > serverRead)
			|| (floor.clearUnread
				&& floor.maxMessageId >= serverRead
				&& serverTop <= floor.maxMessageId);
		if (!covers) {
			if (serverRead > floor.maxMessageId) {
				_floors.erase(it);
				scheduleSave();
			}
			return;
		}
		maxInboxRead = std::max(maxInboxRead, MsgId(floor.maxMessageId));
		if (serverTop <= int32(maxInboxRead.bare) && floor.clearUnread) {
			unreadCount = 0;
		}
	}

private:
	SyncManager() = default;

	std::string statePath() const {
		return (cWorkingDir() + u"tdata/ayu_realtime_sync.json"_q).toStdString();
	}

	AccountSyncState &stateFor(uint64 accountId) {
		auto &st = _accounts[accountId];
		if (st.accountId == 0) {
			st.accountId = accountId;
		}
		if (st.deviceId.empty()) {
			st.deviceId = generateDeviceId();
			scheduleSave();
		}
		return st;
	}

	void setLocalFloor(
			uint64 accountId,
			int64 postboxPeerId,
			int64 threadId,
			int32 maxMessageId,
			bool clearUnread) {
		if (maxMessageId <= 0 && !clearUnread) {
			return;
		}
		const auto key = FloorKey{accountId, postboxPeerId, threadId};
		auto it = _floors.find(key);
		if (it != _floors.end()) {
			if (maxMessageId > it->second.maxMessageId) {
				it->second.maxMessageId = maxMessageId;
				it->second.clearUnread = clearUnread;
			} else if (maxMessageId == it->second.maxMessageId) {
				it->second.clearUnread = it->second.clearUnread || clearUnread;
			} else {
				return;
			}
		} else {
			if (_floors.size() >= kMaxStoredFloors) {
				_floors.erase(_floors.begin());
			}
			_floors.emplace(key, LocalReadFloor{
				.maxMessageId = std::max<int32>(0, maxMessageId),
				.clearUnread = clearUnread,
			});
		}
		scheduleSave();
	}

	void clearLocalFloor(uint64 accountId, int64 postboxPeerId, int64 threadId) {
		const auto key = FloorKey{accountId, postboxPeerId, threadId};
		if (_floors.erase(key) > 0) {
			scheduleSave();
		}
	}

	void scheduleSave() {
		if (!_saveTimer.isActive()) {
			_saveTimer.callOnce(1500);
		}
	}

	void loadState() {
		try {
			std::ifstream file(statePath());
			if (!file.is_open()) {
				return;
			}
			json root;
			file >> root;
			if (root.contains("accounts") && root["accounts"].is_object()) {
				for (const auto &[keyStr, val] : root["accounts"].items()) {
					const uint64 accId = std::stoull(keyStr);
					auto &st = _accounts[accId];
					st.accountId = accId;
					st.secret = val.value("secret", std::string());
					st.deviceId = val.value("deviceId", std::string());
					if (val.contains("lastSeqByRoom") && val["lastSeqByRoom"].is_object()) {
						for (const auto &[room, seqVal] : val["lastSeqByRoom"].items()) {
							if (seqVal.is_number_integer()) {
								st.lastSeqByRoom[room] = std::max<int64>(0, seqVal.get<int64>());
							}
						}
					}
				}
			}
			if (root.contains("floors") && root["floors"].is_array()) {
				for (const auto &entry : root["floors"]) {
					if (!entry.is_object()) {
						continue;
					}
					FloorKey k{
						entry.value("a", uint64(0)),
						entry.value("p", int64(0)),
						entry.value("t", int64(0)),
					};
					LocalReadFloor f{
						entry.value("m", int32(0)),
						entry.value("c", false),
					};
					if (k.accountId != 0 && k.postboxPeerId != 0) {
						_floors[k] = f;
					}
				}
			}
		} catch (...) {
		}
	}

	void saveState() {
		try {
			json root;
			json accountsJson = json::object();
			for (const auto &[accId, st] : _accounts) {
				json seqs = json::object();
				for (const auto &[room, seq] : st.lastSeqByRoom) {
					seqs[room] = seq;
				}
				accountsJson[std::to_string(accId)] = {
					{"secret", st.secret},
					{"deviceId", st.deviceId},
					{"lastSeqByRoom", seqs},
				};
			}
			root["accounts"] = std::move(accountsJson);

			json floorsJson = json::array();
			for (const auto &[k, f] : _floors) {
				floorsJson.push_back({
					{"a", k.accountId},
					{"p", k.postboxPeerId},
					{"t", k.threadId},
					{"m", f.maxMessageId},
					{"c", f.clearUnread},
				});
			}
			root["floors"] = std::move(floorsJson);

			const auto path = statePath();
			const auto tmpPath = path + ".tmp";
			std::ofstream out(tmpPath, std::ios::trunc);
			if (out.is_open()) {
				out << root.dump();
				out.close();
				QFile::remove(QString::fromStdString(path));
				QFile::rename(
					QString::fromStdString(tmpPath),
					QString::fromStdString(path));
			}
		} catch (...) {
		}
	}

	Main::Session *findSession(uint64 accountId) const {
		if (!Core::IsAppLaunched() || !Core::App().domain().started() || Core::Quitting()) {
			return nullptr;
		}
		for (const auto &[index, account] : Core::App().domain().accounts()) {
			if (account) {
				if (const auto session = account->maybeSession()) {
					if (session->userId().bare == accountId) {
						return session;
					}
				}
			}
		}
		return nullptr;
	}

	void tick() {
		if (!Core::IsAppLaunched() || !Core::App().domain().started() || Core::Quitting()) {
			return;
		}
		const auto now = crl::now();
		for (const auto &[index, account] : Core::App().domain().accounts()) {
			if (!account) {
				continue;
			}
			const auto session = account->maybeSession();
			if (!session) {
				continue;
			}
			const auto accId = session->userId().bare;
			auto &st = stateFor(accId);
			if (st.secret.empty()) {
				if (!st.pairingInFlight && (st.lastPairAttemptAt == 0 || now - st.lastPairAttemptAt >= 15000)) {
					startPairLookup(session, /*createIfMissing*/ true);
				}
				continue;
			}
			if (!st.pairingInFlight && (st.lastPairVerifyAt == 0 || now - st.lastPairVerifyAt >= kPairVerifyIntervalMs)) {
				st.lastPairVerifyAt = now;
				startPairLookup(session, /*createIfMissing*/ false);
			}
			flushPendingUnpaired(session);
			flushPendingOutgoing(accId);
			pollEvents(accId, /*allowResetOnStaleSeq*/ true);
		}
	}

	void startPairLookup(not_null<Main::Session*> session, bool createIfMissing) {
		const auto accId = session->userId().bare;
		auto &st = stateFor(accId);
		if (st.pairingInFlight) {
			return;
		}
		st.pairingInFlight = true;
		st.lastPairAttemptAt = crl::now();

		session->api().request(MTPmessages_Search(
			MTP_flags(0),
			MTP_inputPeerSelf(),
			MTP_string(u"#ayu_sync_pair"_q),
			MTP_inputPeerEmpty(),
			MTPInputPeer(),
			MTPVector<MTPReaction>(),
			MTP_int(0),
			MTP_inputMessagesFilterEmpty(),
			MTP_int(0),
			MTP_int(0),
			MTP_int(0),
			MTP_int(0),
			MTP_int(10),
			MTP_int(0),
			MTP_int(0),
			MTP_long(0)
		)).done([this, accId, createIfMissing](const MTPmessages_Messages &result) {
			auto &st = stateFor(accId);
			st.pairingInFlight = false;

			std::optional<std::string> foundKey;
			int32 bestDate = -1;
			int32 bestId = -1;

			const auto scan = [&](const MTPVector<MTPMessage> &messages) {
				for (const auto &msg : messages.v) {
					if (msg.type() != mtpc_message) {
						continue;
					}
					const auto &d = msg.c_message();
					const auto extracted = extractPairKey(qs(d.vmessage()).toStdString());
					if (!extracted) {
						continue;
					}
					const int32 date = d.vdate().v;
					const int32 id = d.vid().v;
					if (!foundKey || date > bestDate || (date == bestDate && id > bestId)) {
						foundKey = extracted;
						bestDate = date;
						bestId = id;
					}
				}
			};

			result.match([](const MTPDmessages_messagesNotModified &) {
			}, [&](const auto &data) {
				scan(data.vmessages());
			});

			if (foundKey) {
				if (st.secret != *foundKey) {
					st.secret = *foundKey;
					st.pendingOutgoing.clear();
					scheduleSave();
					LOG(("AyuRealTimeSync: paired with canonical key from Saved Messages"));
				}
				if (const auto s = findSession(accId)) {
					flushPendingUnpaired(s);
				}
				pollEvents(accId, true);
				return;
			}

			if (!createIfMissing || !st.secret.empty()) {
				return;
			}
			if (!st.retriedEmptyPair) {
				st.retriedEmptyPair = true;
				return;
			}
			const auto s = findSession(accId);
			if (!s) {
				return;
			}
			const auto generated = generateSecretKey();
			st.secret = generated;
			scheduleSave();

			auto action = Api::SendAction(s->data().history(s->user()));
			action.options.silent = true;
			auto msg = Api::MessageToSend(action);
			msg.textWithTags.text = QString::fromStdString(
				std::string(kPairPrefix) + generated
				+ "\nAyuGram Real-Time Sync Key (iPhone ↔ Mac). Keep this message in Saved Messages so your devices pair automatically.");
			s->api().sendMessage(std::move(msg));
			LOG(("AyuRealTimeSync: generated new sync pairing key in Saved Messages"));
			flushPendingUnpaired(s);
		}).fail([this, accId](const MTP::Error &) {
			auto &st = stateFor(accId);
			st.pairingInFlight = false;
		}).send();
	}

	void publishEvent(
			not_null<Main::Session*> session,
			const std::string &kind,
			const json &payload) {
		if (!_initialized) {
			initialize();
		}
		const auto accId = session->userId().bare;
		auto &st = stateFor(accId);
		if (st.secret.empty()) {
			if (st.pendingUnpaired.size() >= kMaxPendingEvents) {
				st.pendingUnpaired.pop_front();
			}
			st.pendingUnpaired.push_back(PendingUnpairedEvent{kind, payload});
			if (!st.pairingInFlight) {
				startPairLookup(session, true);
			}
			return;
		}
		const auto ciphertext = encryptPayload(payload, st.secret);
		if (!ciphertext) {
			return;
		}
		const auto room = roomIdForSecret(st.secret);
		postEventOverHttp(accId, room, st.deviceId, kind, *ciphertext);
	}

	void flushPendingUnpaired(not_null<Main::Session*> session) {
		const auto accId = session->userId().bare;
		auto &st = stateFor(accId);
		if (st.secret.empty() || st.pendingUnpaired.empty()) {
			return;
		}
		auto queued = std::move(st.pendingUnpaired);
		st.pendingUnpaired.clear();
		for (const auto &item : queued) {
			publishEvent(session, item.kind, item.payload);
		}
	}

	void flushPendingOutgoing(uint64 accId) {
		auto &st = stateFor(accId);
		if (st.secret.empty() || st.pendingOutgoing.empty()) {
			return;
		}
		const auto activeRoom = roomIdForSecret(st.secret);
		auto queued = std::move(st.pendingOutgoing);
		st.pendingOutgoing.clear();
		for (const auto &item : queued) {
			if (item.room == activeRoom) {
				postEventOverHttp(accId, item.room, item.sender, item.kind, item.ciphertext);
			}
		}
	}

	void postEventOverHttp(
			uint64 accId,
			const std::string &room,
			const std::string &sender,
			const std::string &kind,
			const std::string &ciphertext) {
		if (!_network) {
			return;
		}
		const QUrl url(QString::fromStdString(
			std::string(kRelayBase) + "/sync/" + room + "/event"));
		QNetworkRequest req(url);
		req.setHeader(QNetworkRequest::ContentTypeHeader, u"application/json"_q);
		req.setTransferTimeout(15000);

		const json body = {
			{"sender", sender},
			{"kind", kind},
			{"ciphertext", ciphertext},
		};
		const std::string bodyStr = body.dump();
		QNetworkReply *reply = _network->post(
			req,
			QByteArray(bodyStr.data(), int(bodyStr.size())));

		QObject::connect(reply, &QNetworkReply::finished, reply, [=, this] {
			if (Core::Quitting() || !_network) {
				reply->deleteLater();
				return;
			}
			const auto status = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const bool failed = (reply->error() != QNetworkReply::NoError)
				|| (status < 200 || status >= 300);
			reply->deleteLater();
			if (failed) {
				auto &st = stateFor(accId);
				if (st.pendingOutgoing.size() >= kMaxPendingEvents) {
					st.pendingOutgoing.pop_front();
				}
				st.pendingOutgoing.push_back(PendingOutgoingEvent{
					room,
					sender,
					kind,
					ciphertext,
				});
			}
		});
	}

	void pollEvents(uint64 accId, bool allowResetOnStaleSeq) {
		if (!_network) {
			return;
		}
		auto &st = stateFor(accId);
		if (st.secret.empty()) {
			return;
		}
		if (st.catchUpInFlight) {
			st.needsAnotherCatchUp = true;
			return;
		}
		const auto secret = st.secret;
		const auto room = roomIdForSecret(secret);
		const int64 since = st.lastSeqByRoom[room];
		const auto device = st.deviceId;

		QUrl url(QString::fromStdString(
			std::string(kRelayBase) + "/sync/" + room + "/events"));
		QUrlQuery query;
		query.addQueryItem(u"since"_q, QString::number(since));
		query.addQueryItem(u"exclude"_q, QString::fromStdString(device));
		url.setQuery(query);

		QNetworkRequest req(url);
		req.setTransferTimeout(15000);

		st.catchUpInFlight = true;
		QNetworkReply *reply = _network->get(req);
		QObject::connect(reply, &QNetworkReply::finished, reply, [=, this] {
			if (Core::Quitting() || !_network) {
				reply->deleteLater();
				return;
			}
			const auto status = reply->attribute(
				QNetworkRequest::HttpStatusCodeAttribute).toInt();
			const bool ok = (reply->error() == QNetworkReply::NoError)
				&& (status >= 200 && status < 300);
			const QByteArray raw = ok ? reply->readAll() : QByteArray();
			reply->deleteLater();

			auto &st = stateFor(accId);
			st.catchUpInFlight = false;

			const auto finishFollowUp = [&] {
				if (st.needsAnotherCatchUp) {
					st.needsAnotherCatchUp = false;
					pollEvents(accId, true);
				}
			};

			if (!ok || raw.isEmpty()) {
				finishFollowUp();
				return;
			}
			if (st.secret != secret || roomIdForSecret(st.secret) != room) {
				finishFollowUp();
				return;
			}

			try {
				const auto parsed = json::parse(raw.constData(), raw.constData() + raw.size());
				const int64 latestSeq = parsed.value("latestSeq", since);
				if (latestSeq < since) {
					st.lastSeqByRoom[room] = 0;
					scheduleSave();
					if (allowResetOnStaleSeq && latestSeq > 0) {
						st.needsAnotherCatchUp = false;
						pollEvents(accId, false);
						return;
					}
				}
				if (parsed.contains("events") && parsed["events"].is_array()) {
					std::vector<json> events;
					for (const auto &ev : parsed["events"]) {
						if (ev.is_object()) {
							events.push_back(ev);
						}
					}
					std::sort(events.begin(), events.end(), [](const json &a, const json &b) {
						return a.value("seq", int64(0)) < b.value("seq", int64(0));
					});
					for (const auto &ev : events) {
						const int64 seq = ev.value("seq", int64(0));
						if (seq > 0 && seq <= st.lastSeqByRoom[room]) {
							continue;
						}
						if (ev.value("sender", std::string()) == device) {
							continue;
						}
						if (seq > st.lastSeqByRoom[room]) {
							st.lastSeqByRoom[room] = seq;
							scheduleSave();
						}
						const auto ciphertext = ev.value("ciphertext", std::string());
						if (!ciphertext.empty()) {
							applyRemoteCiphertext(accId, ciphertext, secret);
						}
					}
				}
				if (latestSeq > st.lastSeqByRoom[room]) {
					st.lastSeqByRoom[room] = latestSeq;
					scheduleSave();
				}
			} catch (...) {
			}
			finishFollowUp();
		});
	}

	void applyRemoteCiphertext(
			uint64 accId,
			const std::string &ciphertext,
			const std::string &secret) {
		const auto payloadOpt = decryptPayload(ciphertext, secret);
		if (!payloadOpt || !payloadOpt->is_object()) {
			return;
		}
		const auto &payload = *payloadOpt;
		const auto type = payload.value("type", std::string());
		const auto session = findSession(accId);
		if (!session) {
			return;
		}

		if (type == "read") {
			if (!payload.contains("peerId") || !payload.contains("maxMessageId")) {
				return;
			}
			const int64 rawPeer = payload["peerId"].get<int64>();
			const int64 rawMaxId = payload["maxMessageId"].get<int64>();
			if (rawMaxId <= 0) {
				return;
			}
			const int64 rawThreadId = payload.contains("threadId") && payload["threadId"].is_number_integer()
				? payload["threadId"].get<int64>()
				: 0;
			const bool clearUnread = payload.value("clearUnread", false);
			const PeerId peerId = desktopPeerIdFromPostbox(rawPeer);
			if (!peerId) {
				return;
			}
			const MsgId maxId(static_cast<int32>(std::clamp<int64>(rawMaxId, 1, std::numeric_limits<int32>::max())));
			const MsgId threadId(rawThreadId > 0 ? static_cast<int32>(std::clamp<int64>(rawThreadId, 1, std::numeric_limits<int32>::max())) : 0);

			setLocalFloor(accId, rawPeer, int64(threadId.bare), int32(maxId.bare), clearUnread);

			ScopedRemoteApply guard;
			const auto history = session->data().historyLoaded(peerId);
			if (!history) {
				return;
			}
			if (threadId > 0) {
				if (const auto topic = history->peer->forumTopicFor(threadId)) {
					topic->replies()->setInboxReadTill(
						maxId,
						clearUnread ? std::optional<int>(0) : std::nullopt);
					Core::App().notifications().clearIncomingFromTopic(topic);
				}
				return;
			}

			history->setUnreadMark(false);
			MsgId effectiveMax = maxId;
			if (clearUnread) {
				if (const auto last = history->lastServerMessage()) {
					if (last->id > effectiveMax && last->out()) {
						effectiveMax = last->id;
					}
				}
			}
			if (history->folderKnown()) {
				std::optional<int> stillUnread;
				const auto last = history->lastServerMessage();
				if (clearUnread && (!last || last->id <= effectiveMax)) {
					stillUnread = 0;
				} else if (const auto localStill = history->countStillUnreadLocal(effectiveMax)) {
					stillUnread = *localStill;
				} else if (clearUnread) {
					stillUnread = 0;
				}
				history->inboxRead(effectiveMax, stillUnread);
			} else {
				history->setInboxReadTill(effectiveMax);
				Core::App().notifications().clearIncomingFromHistory(history);
			}
		} else if (type == "unreadMark") {
			if (!payload.contains("peerId")) {
				return;
			}
			const int64 rawPeer = payload["peerId"].get<int64>();
			const int64 rawThreadId = payload.contains("threadId") && payload["threadId"].is_number_integer()
				? payload["threadId"].get<int64>()
				: 0;
			const PeerId peerId = desktopPeerIdFromPostbox(rawPeer);
			if (!peerId) {
				return;
			}
			clearLocalFloor(accId, rawPeer, rawThreadId);
			if (rawThreadId == 0) {
				ScopedRemoteApply guard;
				if (const auto history = session->data().historyLoaded(peerId)) {
					history->setUnreadMark(true);
				}
			}
		}
	}

	bool _initialized = false;
	std::unique_ptr<QNetworkAccessManager> _network;
	base::Timer _pollTimer;
	base::Timer _saveTimer;
	std::unordered_map<uint64, AccountSyncState> _accounts;
	std::map<FloorKey, LocalReadFloor> _floors;
};

} // namespace

ScopedRemoteApply::ScopedRemoteApply() {
	++gApplyingRemoteDepth;
}

ScopedRemoteApply::~ScopedRemoteApply() {
	if (gApplyingRemoteDepth > 0) {
		--gApplyingRemoteDepth;
	}
}

bool isApplyingRemote() {
	return gApplyingRemoteDepth > 0;
}

void initialize() {
	SyncManager::instance().initialize();
}

void recordLocalRead(
		not_null<Main::Session*> session,
		PeerId peerId,
		MsgId maxMessageId,
		MsgId threadId,
		bool clearUnread) {
	SyncManager::instance().recordLocalRead(
		session,
		peerId,
		maxMessageId,
		threadId,
		clearUnread);
}

void recordLocalUnreadMark(
		not_null<Main::Session*> session,
		PeerId peerId,
		MsgId threadId) {
	SyncManager::instance().recordLocalUnreadMark(session, peerId, threadId);
}

void reconcileDialogReadState(
		not_null<Main::Session*> session,
		PeerId peerId,
		MsgId topMessageId,
		int &unreadCount,
		MsgId &maxInboxRead,
		bool &unreadMark) {
	SyncManager::instance().reconcileDialogReadState(
		session,
		peerId,
		topMessageId,
		unreadCount,
		maxInboxRead,
		unreadMark);
}

void reconcileThreadReadState(
		not_null<Main::Session*> session,
		PeerId peerId,
		MsgId threadId,
		MsgId topMessageId,
		int &unreadCount,
		MsgId &maxInboxRead) {
	SyncManager::instance().reconcileThreadReadState(
		session,
		peerId,
		threadId,
		topMessageId,
		unreadCount,
		maxInboxRead);
}

} // namespace AyuRealTimeSync
