/* expert_info_model.cpp
 * Data model for Expert Info tap data.
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "ui/qt/models/expert_info_model.h"

#include "file.h"
#include <epan/proto.h>

    return 0;
ExpertInfoModel::ExpertInfoModel(QObject *parent)
    : QAbstractTableModel(parent)
{
    strings_.append(QString()); // empty string at index 0
}

ExpertInfoModel::~ExpertInfoModel()
{
    entries_.clear();
    strings_.clear();
}

int ExpertInfoModel::rowCount(const QModelIndex &parent = QModelIndex()) const
{
    /** We are a flat model */
    if (parent.isValid())
        return 0;
    return static_cast<int>(entries_.size());
}

int ExpertInfoModel::columnCount(const QModelIndex &parent = QModelIndex()) const
{
    /** We are a flat model */
    if (parent.isValid())
        return 0;
    return colLast;
}

QVariant ExpertInfoModel::data(const QModelIndex &index, int role = Qt::DisplayRole) const
{
    if (!index.isValid())
        return QVariant();

    const ExpertInfoRecord &record = entries_.at(index.row());

    switch (role) {
        case Qt::DisplayRole:
        case SortRole:
            switch (index.column()) {
                case colPacket:
                    return static_cast<quint32>(record.packet_num);
                case colSeverity:
                    return static_cast<int>(record.severity);
                case colGroup:
                    return static_cast<int>(record.group);
                case colHfId:
                    return static_cast<int>(record.hf_id);
                case colProtocol:
                    return protocolString(record.protocol_idx);
                case colSummary:
                    return summaryString(record.summary_idx);
                case colInfo:
                    return infoString(record.info_idx);
                default:
                    return QVariant();
            }
        case RawValueRole:
            switch (index.column()) {
                case colPacket:
                    return static_cast<quint32>(record.packet_num);
                case colSeverity:
                    return static_cast<int>(record.severity);
                case colGroup:
                    return static_cast<int>(record.group);
                case colHfId:
                    return static_cast<int>(record.hf_id);
                default:
                    return QVariant();
            }
        default:
            return QVariant();
    }
}

QVariant ExpertInfoModel::headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const
{
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        return QVariant();

    switch (section) {
        case colPacket:
            return tr("Packet");
        case colSeverity:
            return tr("Severity");
        case colGroup:
            return tr("Group");
        case colHfId:
            return tr("Field ID");
        case colProtocol:
            return tr("Protocol");
        case colSummary:
            return tr("Summary");
        case colInfo:
            return tr("Info");
        default:
            return QVariant();
    }
}

void ExpertInfoModel::addEntry(const expert_info_t& expert_info, column_info *cinfo)
{
    /* We dont emit signals here. Signals are emitted with tapDraw */

    ExpertInfoRecord record;
    record.packet_num = expert_info.packet_num;
    record.hf_id = static_cast<int32_t>(expert_info.hf_index);
    record.severity = static_cast<int16_t>(expert_info.severity);
    record.group = static_cast<int16_t>(expert_info.group);

    QString protocol = QString::fromUtf8(expert_info.protocol);
    if (! strings_.contains(protocol)) {
        strings_.append(protocol);
    }
    record.protocol_idx = strings_.indexOf(protocol);

    QString summary = QString::fromUtf8(expert_info.summary);
    if (! strings_.contains(summary)) {
        strings_.append(summary);
    }
    record.summary_idx = strings_.indexOf(summary);

    if(cinfo) {
        QString info = col_get_text(cinfo, COL_INFO);
        if (! strings_.contains(info)) {
            strings_.append(info);
        }
        record.info_idx = strings_.indexOf(info);
    } else {
        record.info_idx = strings_.indexOf(QString());
    }

    entries_.append(record);
}

void ExpertInfoModel::tapReset(void *eid_ptr)
{
    ExpertInfoModel *model = static_cast<ExpertInfoModel*>(eid_ptr);
    if (model) {
        model->beginResetModel();
        model->clear();
        model->endResetModel();
    }
}

tap_packet_status ExpertInfoModel::tapPacket(void *eid_ptr, struct _packet_info *pinfo, struct epan_dissect *, const void *data, tap_flags_t)
{
    ExpertInfoModel *model = static_cast<ExpertInfoModel*>(eid_ptr);
    const expert_info_t *expert_info = static_cast<const expert_info_t*>(data);

    if (!model || !pinfo || !expert_info)
        return TAP_PACKET_DONT_REDRAW;

    // Note: We don't emit signals here for performance.
    // Signals are batched in tapDraw().
    model->addEntry(*expert_info, pinfo->cinfo);

    return TAP_PACKET_REDRAW;
}

void ExpertInfoModel::tapDraw(void *eid_ptr)
{
    ExpertInfoModel *model = static_cast<ExpertInfoModel*>(eid_ptr);
    if (model) {
        model->beginResetModel();
        model->endResetModel();
    }
}
