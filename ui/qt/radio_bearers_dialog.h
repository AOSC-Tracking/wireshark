/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __RADIO_BEARERS_DIALOG_H__
#define __RADIO_BEARERS_DIALOG_H__

#include "wireshark_dialog.h"
#include <ui/tap-rb-graph.h>

#include <ui/qt/widgets/qcustomplot.h>

class QMenu;
class QRubberBand;

namespace Ui {
class RadioBearersDialog;
}

class RadioBearersDialog : public WiresharkDialog
{
    Q_OBJECT

public:
    explicit RadioBearersDialog(QWidget &parent, CaptureFile &cf);
    ~RadioBearersDialog();

signals:
    void goToPacket(int packet_num);

protected:
    void showEvent(QShowEvent *event);
    void keyPressEvent(QKeyEvent *event);

private:
    Ui::RadioBearersDialog *ui;
    bool mouse_drags_;
    QRubberBand *rubber_band_;
    QPoint rb_origin_;
    QMenu *ctx_menu_;

    // Data gleaned directly from tapping packets
    struct rb_plot plot_;

    // Data to identify radio bearers linked lists and QCPGraphs
    struct bearer_id {
        uint8_t  lcid;
        uint8_t  rbid;
        uint16_t ueid;
        uint32_t fnum;

        // Define less-than operator for QMap key comparison
        bool operator<(const bearer_id &other) const {
            return std::tie(lcid, rbid, ueid, fnum) < std::tie(other.lcid, other.rbid, other.ueid, other.fnum);
        }
    };

    // Data
    QMultiMap<double, struct rb_segment *> time_stamp_map_;  // used for mapping clicks back to segment/frame
    QMap<double, struct rb_segment *> sequence_num_map_;

    QMap<bearer_id, QCPGraph*> graph_map_;
    QCPItemTracer *tracer_;
    uint32_t packet_num_;

    void completeGraph(void);
    void loadGraphData(void);
    void fillGraph(void);

    void zoomAxes(bool in);
    void zoomXAxis(bool in);
    void zoomYAxis(bool in);

    void panAxes(int x_pixels, int y_pixels);
    QRectF getZoomRanges(QRect zoom_rect);

    void toggleTracerStyle(bool force_default);

private slots:
    void showContextMenu(const QPoint &pos);
    void findPacketNumForCoords(double x, double y);
    void graphClicked(QMouseEvent *event);
    void mouseMoved(QMouseEvent *event);
    void mouseReleased(QMouseEvent *event);
    void resetAxes();

    void on_dragRadioButton_toggled(bool checked);
    void on_zoomRadioButton_toggled(bool checked);
    void on_resetButton_clicked();

    void on_actionReset_triggered();
    void on_actionZoomIn_triggered();
    void on_actionZoomOut_triggered();
    void on_actionMoveUp10_triggered();
    void on_actionMoveLeft10_triggered();
    void on_actionMoveRight10_triggered();
    void on_actionMoveDown10_triggered();
    void on_actionMoveUp1_triggered();
    void on_actionMoveLeft1_triggered();
    void on_actionMoveRight1_triggered();
    void on_actionMoveDown1_triggered();
    void on_actionDragZoom_triggered();
    void on_actionMoveUp100_triggered();
    void on_actionMoveDown100_triggered();
    void on_actionGoToPacket_triggered();
    void on_actionCrosshairs_triggered();

    void on_buttonBox_accepted();
};

#endif // __RADIO_BEARERS_DIALOG_H__
