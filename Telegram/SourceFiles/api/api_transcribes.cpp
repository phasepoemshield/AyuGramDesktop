/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "api/api_transcribes.h"

#include "apiwrap.h"
#include "api/api_text_entities.h"
#include "data/data_channel.h"
#include "data/data_document.h"
#include "data/data_peer.h"
#include "data/data_session.h"
#include "history/history.h"
#include "history/history_item.h"
#include "history/history_item_helpers.h"
#include "lang/lang_keys.h"
#include "main/main_app_config.h"
#include "main/main_session.h"
#include "main/main_session_settings.h"
#include "spellcheck/spellcheck_types.h"

#include <QtCore/QHash>
#include <QtCore/QSet>
#include <QtCore/QStringList>
#include <QtCore/QTextBoundaryFinder>

namespace Api {
namespace {

QString ExtractSummary(const QString &text) {
	const auto budget = std::min(qsizetype(480), text.size() / 2);
	if (budget < 2) {
		return {};
	}
	struct Sentence {
		QString text;
		QSet<QString> words;
	};
	auto sentences = std::vector<Sentence>();
	auto frequencies = QHash<QString, int>();
	for (const auto &paragraph : text.split(u'\n', Qt::SkipEmptyParts)) {
		auto boundary = QTextBoundaryFinder(QTextBoundaryFinder::Sentence, paragraph);
		for (auto start = qsizetype(0); ; ) {
			const auto end = boundary.toNextBoundary();
			if (end < 0) {
				break;
			}
			auto sentence = paragraph.mid(start, end - start).trimmed();
			start = end;
			if (sentence.isEmpty()) {
				continue;
			}
			auto words = QSet<QString>();
			auto word = QString();
			for (const auto letter : sentence.toLower() + u' ') {
				if (letter.isLetterOrNumber()) {
					word.append(letter);
				} else {
					if (word.size() >= 4 && !words.contains(word)) {
						words.insert(word);
						++frequencies[word];
					}
					word.clear();
				}
			}
			sentences.push_back({ std::move(sentence), std::move(words) });
		}
	}
	auto ranked = std::vector<std::pair<qsizetype, size_t>>();
	for (auto i = size_t(0); i != sentences.size(); ++i) {
		const auto &words = sentences[i].words;
		auto score = 0;
		for (const auto &word : words) {
			score += std::min(3, frequencies.value(word) - 1);
		}
		ranked.emplace_back(-score / std::max(qsizetype(1), words.size() / 4), i);
	}
	std::sort(ranked.begin(), ranked.end());
	auto selected = std::vector<size_t>();
	auto remaining = budget;
	for (const auto &entry : ranked) {
		const auto index = entry.second;
		const auto length = sentences[index].text.size();
		if (length <= remaining) {
			selected.push_back(index);
			remaining -= length + 1;
			if (selected.size() == 3) {
				break;
			}
		}
	}
	if (selected.empty()) {
		const auto &source = ranked.empty() ? text : sentences[ranked.front().second].text;
		auto boundary = QTextBoundaryFinder(QTextBoundaryFinder::Grapheme, source);
		boundary.setPosition(budget - 1);
		const auto end = boundary.isAtBoundary()
			? boundary.position()
			: boundary.toPreviousBoundary();
		return source.left(end).trimmed() + u'…';
	}
	std::sort(selected.begin(), selected.end());
	auto result = QStringList();
	for (const auto index : selected) {
		result.push_back(sentences[index].text);
	}
	return result.join(u'\n');
}

} // namespace

Transcribes::Transcribes(not_null<ApiWrap*> api)
: _session(&api->session())
, _api(&api->instance()) {
}

bool Transcribes::isRated(not_null<HistoryItem*> item) const {
	const auto fullId = item->fullId();
	for (const auto &[transcribeId, id] : _ids) {
		if (id == fullId) {
			return _session->settings().isTranscriptionRated(transcribeId);
		}
	}
	return false;
}

void Transcribes::rate(not_null<HistoryItem*> item, bool isGood) {
	const auto fullId = item->fullId();
	for (const auto &[transcribeId, id] : _ids) {
		if (id == fullId) {
			_api.request(MTPmessages_RateTranscribedAudio(
				item->history()->peer->input(),
				MTP_int(item->id),
				MTP_long(transcribeId),
				MTP_bool(isGood))).send();
			_session->settings().markTranscriptionAsRated(transcribeId);
			_session->saveSettings();
			return;
		}
	}
}

bool Transcribes::freeFor(not_null<HistoryItem*> item) const {
	if (const auto channel = item->history()->peer->asMegagroup()) {
		const auto owner = &channel->owner();
		return channel->levelHint() >= owner->groupFreeTranscribeLevel();
	}
	return false;
}

bool Transcribes::trialsSupport() {
	if (!_trialsSupport) {
		const auto count = _session->appConfig().get<int>(
			u"transcribe_audio_trial_weekly_number"_q,
			0);
		const auto until = _session->appConfig().get<int>(
			u"transcribe_audio_trial_cooldown_until"_q,
			0);
		_trialsSupport = (count > 0) || (until > 0);
	}
	return *_trialsSupport;
}

TimeId Transcribes::trialsRefreshAt() {
	if (_trialsRefreshAt < 0) {
		_trialsRefreshAt = _session->appConfig().get<int>(
			u"transcribe_audio_trial_cooldown_until"_q,
			0);
	}
	return _trialsRefreshAt;
}

int Transcribes::trialsCount() {
	if (_trialsCount < 0) {
		_trialsCount = _session->appConfig().get<int>(
			u"transcribe_audio_trial_weekly_number"_q,
			-1);
		return std::max(_trialsCount, 0);
	}
	return _trialsCount;
}

crl::time Transcribes::trialsMaxLengthMs() const {
	return 1000 * _session->appConfig().get<int>(
		u"transcribe_audio_trial_duration_max"_q,
		300);
}

void Transcribes::toggle(not_null<HistoryItem*> item) {
	const auto id = item->fullId();
	auto i = _map.find(id);
	if (i == _map.end()) {
		load(item);
		_session->data().requestItemResize(item);
	} else if (!i->second.requestId) {
		i->second.shown = !i->second.shown;
		if (i->second.roundview) {
			_session->data().requestItemViewRefresh(item);
		}
		_session->data().requestItemResize(item);
	}
}

void Transcribes::toggleSummary(not_null<HistoryItem*> item) {
	const auto id = item->fullId();
	auto i = _summaries.find(id);
	if (i == _summaries.end()) {
		summarize(item);
	} else if (!i->second.loading) {
		auto &entry = i->second;
		if (entry.result.empty()
			|| (entry.local && entry.sourceText != item->translatedText().text)) {
			summarize(item);
		} else {
			entry.shown = !entry.shown;
			_session->data().requestItemResize(item);
			if (entry.shown) {
				_session->data().requestItemShowHighlight(item);
			}
		}
	}
}

const Transcribes::Entry &Transcribes::entry(
		not_null<HistoryItem*> item) const {
	static auto empty = Entry();
	const auto i = _map.find(item->fullId());
	return (i != _map.end()) ? i->second : empty;
}

const SummaryEntry &Transcribes::summary(
		not_null<const HistoryItem*> item) const {
	static const auto empty = SummaryEntry();
	const auto i = _summaries.find(item->fullId());
	return (i != _summaries.end()) ? i->second : empty;
}

void Transcribes::apply(const MTPDupdateTranscribedAudio &update) {
	const auto id = update.vtranscription_id().v;
	const auto i = _ids.find(id);
	if (i == _ids.end()) {
		return;
	}
	const auto j = _map.find(i->second);
	if (j == _map.end()) {
		return;
	}
	const auto text = qs(update.vtext());
	j->second.result = text;
	j->second.pending = update.is_pending();
	if (const auto item = _session->data().message(i->second)) {
		if (j->second.roundview) {
			_session->data().requestItemViewRefresh(item);
		}
		_session->data().requestItemResize(item);
	}
}

void Transcribes::load(not_null<HistoryItem*> item) {
	if (!item->isHistoryEntry() || item->isLocal()) {
		return;
	}
	const auto toggleRound = [](not_null<HistoryItem*> item, Entry &entry) {
		if (const auto media = item->media()) {
			if (const auto document = media->document()) {
				if (document->isVideoMessage()) {
					entry.roundview = true;
					document->owner().requestItemViewRefresh(item);
				}
			}
		}
	};
	const auto id = item->fullId();
	const auto requestId = _api.request(MTPmessages_TranscribeAudio(
		item->history()->peer->input(),
		MTP_int(item->id)
	)).done([=](const MTPmessages_TranscribedAudio &result) {
		const auto &data = result.data();

		{
			const auto trialsCountChanged = data.vtrial_remains_num()
				&& (_trialsCount != data.vtrial_remains_num()->v);
			if (trialsCountChanged) {
				_trialsCount = data.vtrial_remains_num()->v;
			}
			const auto refreshAtChanged = data.vtrial_remains_until_date()
				&& (_trialsRefreshAt != data.vtrial_remains_until_date()->v);
			if (refreshAtChanged) {
				_trialsRefreshAt = data.vtrial_remains_until_date()->v;
			}
			if (trialsCountChanged) {
				ShowTrialTranscribesToast(_trialsCount, _trialsRefreshAt);
			}
		}

		auto &entry = _map[id];
		entry.requestId = 0;
		entry.pending = data.is_pending();
		entry.result = qs(data.vtext());
		_ids.emplace(data.vtranscription_id().v, id);
		if (const auto item = _session->data().message(id)) {
			toggleRound(item, entry);
			_session->data().requestItemResize(item);
		}
	}).fail([=](const MTP::Error &error) {
		auto &entry = _map[id];
		entry.requestId = 0;
		entry.pending = false;
		entry.failed = true;
		if (error.type() == u"MSG_VOICE_TOO_LONG"_q) {
			entry.toolong = true;
		}
		if (const auto item = _session->data().message(id)) {
			toggleRound(item, entry);
			_session->data().requestItemResize(item);
		}
	}).send();
	auto &entry = _map.emplace(id).first->second;
	entry.requestId = requestId;
	entry.shown = true;
	entry.failed = false;
	entry.pending = false;
}

void Transcribes::summarizeLocally(not_null<HistoryItem*> item, bool shown) {
	auto &entry = _summaries[item->fullId()];
	entry.sourceText = item->translatedText().text;
	entry.result = TextWithEntities(ExtractSummary(entry.sourceText.trimmed()));
	entry.languageId = item->history()->translatedTo();
	entry.local = true;
	entry.loading = false;
	entry.requestId = 0;
	entry.shown = shown && !entry.result.empty();
	item->setHasSummaryEntry();
	_session->data().requestItemTextRefresh(item);
	if (entry.shown) {
		_session->data().requestItemShowHighlight(item);
	}
}

void Transcribes::summarize(not_null<HistoryItem*> item) {
	if (!item->isHistoryEntry() || item->isLocal()) {
		return;
	}
	if (!_session->premium() || !item->canBeSummarized()) {
		summarizeLocally(item);
		return;
	}

	const auto id = item->fullId();
	const auto translatedTo = item->history()->translatedTo();
	const auto langCode = translatedTo
		? translatedTo.twoLetterCode()
		: QString();
	const auto requestId = _api.request(MTPmessages_SummarizeText(
		langCode.isEmpty()
			? MTP_flags(0)
			: MTP_flags(MTPmessages_summarizeText::Flag::f_to_lang),
		item->history()->peer->input(),
		MTP_int(item->id),
		langCode.isEmpty() ? MTPstring() : MTP_string(langCode),
		MTPstring() // tone
	)).done([=](const MTPTextWithEntities &result) {
		const auto item = _session->data().message(id);
		if (!item) {
			_summaries.erase(id);
			return;
		}
		const auto &data = result.data();
		if (qs(data.vtext()).trimmed().isEmpty()) {
			summarizeLocally(item);
			return;
		}
		auto &entry = _summaries[id];
		entry.requestId = 0;
		entry.loading = false;
		entry.local = false;
		entry.sourceText.clear();
		entry.languageId = translatedTo;
		entry.result = TextWithEntities(
			qs(data.vtext()),
			Api::EntitiesFromMTP(_session, data.ventities().v));
		_session->data().requestItemTextRefresh(item);
		_session->data().requestItemShowHighlight(item);
	}).fail([=](const MTP::Error &) {
		if (const auto item = _session->data().message(id)) {
			summarizeLocally(item);
		} else {
			_summaries.erase(id);
		}
	}).send();

	auto &entry = _summaries.emplace(id).first->second;
	entry.requestId = requestId;
	entry.shown = true;
	entry.loading = true;

	item->setHasSummaryEntry();
	_session->data().requestItemResize(item);
}

void Transcribes::checkSummaryToTranslate(FullMsgId id) {
	const auto i = _summaries.find(id);
	if (i == _summaries.end() || i->second.loading || i->second.result.empty()) {
		return;
	}
	const auto item = _session->data().message(id);
	if (!item) {
		return;
	}
	const auto translatedTo = item->history()->translatedTo();
	if (i->second.local) {
		if (i->second.sourceText != item->translatedText().text) {
			summarizeLocally(item, i->second.shown);
		}
	} else if (i->second.languageId != translatedTo) {
		i->second.result = tr::lng_contacts_loading(tr::now, tr::italic);
		summarize(item);
	}
}

} // namespace Api
