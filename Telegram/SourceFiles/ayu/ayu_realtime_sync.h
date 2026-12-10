// This is the source code of AyuGram for Desktop.
//
// Real-time E2E-encrypted sync client compatible with AyuGram-iOS
// (ayugram-voip.vil55tim.workers.dev/sync/).
#pragma once

#include "base/basic_types.h"
#include "data/data_msg_id.h"
#include "data/data_peer_id.h"

namespace Main {
class Session;
} // namespace Main

namespace AyuRealTimeSync {

void initialize();

[[nodiscard]] bool isApplyingRemote();

class ScopedRemoteApply {
public:
	ScopedRemoteApply();
	~ScopedRemoteApply();

	ScopedRemoteApply(const ScopedRemoteApply &) = delete;
	ScopedRemoteApply &operator=(const ScopedRemoteApply &) = delete;
};

void recordLocalRead(
	not_null<Main::Session*> session,
	PeerId peerId,
	MsgId maxMessageId,
	MsgId threadId,
	bool clearUnread);

void recordLocalUnreadMark(
	not_null<Main::Session*> session,
	PeerId peerId,
	MsgId threadId);

void reconcileDialogReadState(
	not_null<Main::Session*> session,
	PeerId peerId,
	MsgId topMessageId,
	int &unreadCount,
	MsgId &maxInboxRead,
	bool &unreadMark);

void reconcileThreadReadState(
	not_null<Main::Session*> session,
	PeerId peerId,
	MsgId threadId,
	MsgId topMessageId,
	int &unreadCount,
	MsgId &maxInboxRead);

} // namespace AyuRealTimeSync
