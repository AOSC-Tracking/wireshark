/** @file
 *
 * Data model for Expert Info tap data.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef EXPERT_INFO_MODEL_H
#define EXPERT_INFO_MODEL_H

#include <config.h>

#include <QAbstractTableModel>
#include <QVector>
#include <QStringList>

#include <epan/expert.h>
#include <epan/tap.h>
#include <epan/column-utils.h>

// Structure for storing an expert info record
struct ExpertInfoRecord {
    uint32_t packet_num;      // Frame number (4 bytes)
    int32_t  hf_id;           // Header field ID for filtering (4 bytes)
    int16_t  severity;        // PI_ERROR, PI_WARN, etc. (2 bytes)
    int16_t  group;           // PI_MALFORMED, PI_REASSEMBLE, etc. (2 bytes)
    qsizetype protocol_idx;    // Index into string pool (4 bytes)
    qsizetype summary_idx;     // Index into string pool (4 bytes)
    qsizetype info_idx;        // Index into string pool (4 bytes)
};

class ExpertInfoModel : public QAbstractTableModel
{
public:

    enum ExpertColumn {
        colPacket = 0,  // Frame number
        colSeverity,    // Severity level (PI_ERROR, PI_WARN, PI_NOTE, PI_CHAT, PI_COMMENT)
        colGroup,       // Expert group (PI_MALFORMED, PI_PROTOCOL, etc.)
        colHfId,        // Header field ID
        colProtocol,    // Protocol name
        colSummary,     // Expert summary text
        colInfo,        // Column info text
        colLast
    };

    enum Role {
        RawValueRole = Qt::UserRole,    // Returns raw int/uint values
        SortRole                        // Returns optimized values suitable for sorting
    };

    explicit ExpertInfoModel(QObject *parent = nullptr);
    ~ExpertInfoModel() override;

    // QAbstractTableModel interface
    int rowCount(const QModelIndex &parent = QModelIndex()) const;
    int columnCount(const QModelIndex &parent = QModelIndex()) const;
    QVariant data(const QModelIndex &index, int role = Qt::DisplayRole) const;
    QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const;

    /**
     * Direct access to stored records for performance-critical operations.
     *
     * We need to access certain internal informatino from the proxy model to speed up access. If
     * we avoid having these shortcut methods, we would have to go through ::data for everyone of these
     * These avoid QVariant boxing overhead for performance-critical operations, aka we would otherwise
     */
    const ExpertInfoRecord& recordAt(int row) const { return entries_[row]; }
    QString protocolString(qsizetype idx) const { return strings_.at(idx); }
    QString summaryString(qsizetype idx) const { return strings_.at(idx); }
    QString infoString(qsizetype idx) const { return strings_.at(idx); }

    // Callbacks for register_tap_listener
    static void tapReset(void *eid_ptr);
    static tap_packet_status tapPacket(void *eid_ptr, struct _packet_info *pinfo, struct epan_dissect *, const void *data, tap_flags_t flags);
    static void tapDraw(void *eid_ptr);

protected:
    // Data management
    void addEntry(const expert_info_t& expert_info, column_info *cinfo);
    void clear();
    int entryCount() const { return static_cast<int>(entries_.size()); }

private:
    QVector<ExpertInfoRecord> entries_;
    QStringList strings_;

    QHash<int16_t, int> severityCounts_;
};
#endif // EXPERT_INFO_MODEL_H
