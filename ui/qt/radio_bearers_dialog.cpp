/* radio_bearers_dialog.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "radio_bearers_dialog.h"
#include <ui_radio_bearers_dialog.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/tap.h>
#include <epan/stat_tap_ui.h>

#include <epan/tvbuff-int.h>
#include <epan/tvbuff.h>

#include <ui/qt/utils/tango_colors.h>

#include <QMenu>
#include <QRubberBand>

#include <wsutil/utf8_entities.h>
#include <ui/qt/utils/qt_ui_utils.h>
#include "main_application.h"
#include "simple_dialog.h"
#include "ui/qt/widgets/wireshark_file_dialog.h"

#include <epan/dissectors/packet-rlc-lte.h>
#include <epan/dissectors/packet-rlc-3gpp-common.h>


#include <ui/tap-rb-graph.h>


const QRgb graph_color_lte_srb = tango_sky_blue_4;    /* LTE: Blue for Signaling Radio Bearers */
const QRgb graph_color_lte_drb = tango_chameleon_4;   /* LTE: Green for Data Radio Bearers */
const QRgb graph_color_lte_srb0 = tango_aluminium_4;  /* LTE: Grey for SRB0 */
const QRgb graph_color_nr_srb = tango_sky_blue_5;     /* NR: Dark Blue for Signaling Radio Bearers */
const QRgb graph_color_nr_drb = tango_chameleon_5;    /* NR: Dark Green for Data Radio Bearers */
const QRgb graph_color_nr_srb0 = tango_aluminium_5;   /* NR: Dark Grey for SRB0 */
// Size of selectable packet points in the base graph
const double pkt_point_size_ = 9.0;
const uint8_t graph_line_width_srb = 2;
const uint8_t graph_line_width_drb = 2.5;

// Constructor.
RadioBearersDialog::RadioBearersDialog(QWidget &parent, CaptureFile &cf) :
    WiresharkDialog(parent, cf),
    ui(new Ui::RadioBearersDialog),
    mouse_drags_(true),
    rubber_band_(NULL),
    packet_num_(0)
{
    ui->setupUi(this);
    loadGeometry(parent.width() * 4 / 5, parent.height() * 3 / 4);

    QCustomPlot *rp = ui->bearerPlot;
    rp->xAxis->setLabel(tr("Time"));
    rp->yAxis->setLabel(tr("Logical Channel Identity"));

    // TODO: couldn't work out how to tell rp->yAxis not to label fractions of a LCID...

    ui->dragRadioButton->setChecked(mouse_drags_);

    ctx_menu_ = new QMenu(this);
    ctx_menu_->addAction(ui->actionZoomIn);
    ctx_menu_->addAction(ui->actionZoomInX);
    ctx_menu_->addAction(ui->actionZoomInY);
    ctx_menu_->addAction(ui->actionZoomOut);
    ctx_menu_->addAction(ui->actionZoomOutX);
    ctx_menu_->addAction(ui->actionZoomOutY);
    ctx_menu_->addAction(ui->actionReset);
    ctx_menu_->addSeparator();
    ctx_menu_->addAction(ui->actionMoveRight10);
    ctx_menu_->addAction(ui->actionMoveLeft10);
    ctx_menu_->addAction(ui->actionMoveUp10);
    ctx_menu_->addAction(ui->actionMoveUp100);
    ctx_menu_->addAction(ui->actionMoveDown10);
    ctx_menu_->addAction(ui->actionMoveDown100);
    ctx_menu_->addAction(ui->actionMoveRight1);
    ctx_menu_->addAction(ui->actionMoveLeft1);
    ctx_menu_->addAction(ui->actionMoveUp1);
    ctx_menu_->addAction(ui->actionMoveDown1);
    ctx_menu_->addSeparator();
    ctx_menu_->addAction(ui->actionGoToPacket);
    ctx_menu_->addSeparator();
    ctx_menu_->addAction(ui->actionDragZoom);
    ctx_menu_->addAction(ui->actionCrosshairs);
    ctx_menu_->addSeparator();
    set_action_shortcuts_visible_in_context_menu(ctx_menu_->actions());

    rp->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(rp, &QCustomPlot::customContextMenuRequested, this, &RadioBearersDialog::showContextMenu);

    // Zero out this struct.
    memset(&plot_, 0, sizeof(plot_));

    completeGraph();

    ui->hintLabel->setText("");
}

// Destructor
RadioBearersDialog::~RadioBearersDialog()
{
    delete ui;
}

void RadioBearersDialog::completeGraph(void)
{
    loadGraphData();

    // Set window title here.
    if (cap_file_.capFile()) {
        QString dlg_title = tr("Wireshark • LTE/NR Radio Bearers Viewer • %1")
                                .arg(cap_file_.fileName());
        setWindowTitle(dlg_title);
    }

    // Set colours/styles for each of the traces on the graph.
    QCustomPlot *sp = ui->bearerPlot; /* Get the reference to the QCustomPlot component */

    // Reset for refresh support
    sp->clearGraphs();
    sp->clearItems();
    graph_map_.clear();
    tracer_ = nullptr;

    // No data: show empty plot safely
    if (plot_.graphs == NULL) {
        sp->replot();
        return;
    }

    // Read the rb_plot list of graphs and create a QCPGraph for each of them.
    for (struct rb_graph *graph_data = plot_.graphs; graph_data != NULL; graph_data = graph_data->next) {
        // base_graph_ is QCPGraph*. This now represents **A** graph.
        QCPGraph *q_graph_item = sp->addGraph(); /* All: Selectable segments */
        if (graph_data->tech) { /* NR = 1 */
            if (graph_data->is_drb) {
                q_graph_item->setPen(QPen(QBrush(graph_color_nr_drb), graph_line_width_drb));
            } else {
                if (graph_data->rbid) { /* Not SRB0 */
                    q_graph_item->setPen(QPen(QBrush(graph_color_nr_srb), graph_line_width_srb));
                } else {
                    q_graph_item->setPen(QPen(QBrush(graph_color_nr_srb0), graph_line_width_srb));
                }
            }
        } else { /* LTE: */
            if (graph_data->is_drb) {
                q_graph_item->setPen(QPen(QBrush(graph_color_lte_drb), graph_line_width_drb));
            } else {
                if (graph_data->rbid) { // Not SRB0
                    q_graph_item->setPen(QPen(QBrush(graph_color_lte_srb), graph_line_width_srb));
                } else {
                    q_graph_item->setPen(QPen(QBrush(graph_color_lte_srb0), graph_line_width_srb));
                }
            }
        }

        // Build ID of this rb_graph struct to map the QCPGraph object
        bearer_id bid = {
            .lcid = graph_data->lcid,
            .rbid = graph_data->rbid,
            .ueid = graph_data->ueid,
            .fnum = graph_data->fnum
        };
        graph_map_[bid] = q_graph_item;

    }

    // Safety check
    if (sp->graphCount() == 0) {
        sp->replot();
        return;
    }

    // Create tracer
    tracer_ = new QCPItemTracer(sp);
    tracer_->setVisible(false);
    toggleTracerStyle(true);

    connect(sp, SIGNAL(mousePress(QMouseEvent*)), this, SLOT(graphClicked(QMouseEvent*)));
    connect(sp, SIGNAL(mouseMove(QMouseEvent*)), this, SLOT(mouseMoved(QMouseEvent*)));
    connect(sp, SIGNAL(mouseRelease(QMouseEvent*)), this, SLOT(mouseReleased(QMouseEvent*)));

    // Extract the data that the graph can use.
    fillGraph();
}

// Load the tap bearer data into graph segments.
void RadioBearersDialog::loadGraphData(void)
{
    char *err_string = NULL;

    // Rescan for bearer data.
    rrc_plot_graph_list_free(&plot_);
    if (!rrc_plot_graph_list_get(cap_file_.capFile(), &plot_, &err_string)) {
        // Pop up an error box to report error.
        simple_error_message_box("%s", err_string);
        g_free(err_string);
        return;
    }
}

void RadioBearersDialog::fillGraph(void)
{
    QCustomPlot *sp = ui->bearerPlot;

    // We should always have x graphs, but cover case if no data was found.
    if (sp->graphCount() < 1) {
        return;
    }

    tracer_->setGraph(NULL);

    // Show all graphs with data we find.
    for (int i = 0; i < sp->graphCount(); i++) {
        sp->graph(i)->data()->clear();
        sp->graph(i)->setVisible(true);
    }

    // Map timestamps -> segments (time_stamp_map_) in first pass.
    for (struct rb_graph *graph_data = plot_.graphs; graph_data != NULL; graph_data = graph_data->next) {
        time_stamp_map_.clear();
        for (struct rb_segment *seg = graph_data->segments; seg != NULL; seg = seg->next) {
            double ts = seg->rel_secs + seg->rel_usecs / 1000000.0;
            time_stamp_map_.insert(ts, seg);
        }

        // Now LCIDs.
        QVector<double> lcid_time, lcid;

        // Run through the segments to get the data.
        for (struct rb_segment *seg = graph_data->segments; seg != NULL; seg = seg->next) {
            double ts = seg->rel_secs + (seg->rel_usecs / 1000000.0);
            lcid_time.append(ts);
            if (graph_data->tech) { /* Draw NR bearers on the negative LCID axis. */
                lcid.append(seg->lcid * -1);
            } else {
                lcid.append(seg->lcid);
            }
        }

        // Set style and data to the appropriate QCPGraph (find with Bearer ID)
        bearer_id bid = {
            .lcid = graph_data->lcid,
            .rbid = graph_data->rbid,
            .ueid = graph_data->ueid,
            .fnum = graph_data->fnum
        };
        QCPGraph *q_graph_item = graph_map_.value(bid);
        // Make sure it is found
        if (q_graph_item == nullptr) {
            continue;
        }

        q_graph_item->setLineStyle(QCPGraph::lsStepLeft);
        q_graph_item->setScatterStyle(QCPScatterStyle(QCPScatterStyle::ssDisc, pkt_point_size_));

        // Add the data from the graphs.
        // N.B. passing true to assume the timestamps are already sorted..
        q_graph_item->setData(lcid_time, lcid, true);

        // This is why, in mouseMoved(), we only match the entries
        // corresponding to data segments (base_graph_)...

        // Add bearer information label on top of bearer.
        QString label;
        label.reserve(128);
        uint8_t rlcModeValue = graph_data->segments->rlcMode; /* Use the 1st segment's mode */
        label = tr("%1 %2 (%3)")
                .arg(graph_data->is_drb ? tr("DRB") : tr("SRB"))
                .arg(graph_data->rbid)
                .arg((rlcModeValue & RLC_AM_MODE) ? tr("AM") :
                     (rlcModeValue & RLC_UM_MODE) ? tr("UM") :
                     (rlcModeValue & RLC_TM_MODE) ? tr("TM") :
                     tr("Unknown"));
        // TODO: Here is some extra info that could be added later/based on user preference?
        //      .arg(graph_data->tech ? tr("NR") : tr("LTE"))
        //      .arg(graph_data->lcid)
        //      .arg(graph_data->fnum)
        //      .arg(QString::number(lcid_time.first(), 'f', 3));
        QCPItemText *groupTracerText = new QCPItemText(sp);
        groupTracerText->position->setType(QCPItemPosition::ptPlotCoords);
        groupTracerText->setPositionAlignment(Qt::AlignLeft|Qt::AlignBottom);
        groupTracerText->position->setCoords(lcid_time.first(), lcid.first()); /* lower right corner of axis rect */
        groupTracerText->setText(label);
        groupTracerText->setTextAlignment(Qt::AlignRight);
        groupTracerText->setFont(QFont(font().family(), 9));
        groupTracerText->setColor(QColor("#454545"));
        groupTracerText->setPadding(QMargins(8, 0, 0, 0));
    }

    sp->setEnabled(true);

    // Auto-size...
    mouseMoved(NULL);
    resetAxes();

    // XXX QCustomPlot doesn't seem to draw any sort of focus indicator.
    sp->setFocus();

}

// Copied from RLC graph, seems like a kludge to get the graph resized immediately after it is built...
void RadioBearersDialog::showEvent(QShowEvent *)
{
    resetAxes();
}

// Respond to a key press.
void RadioBearersDialog::keyPressEvent(QKeyEvent *event)
{
    int pan_pixels = (event->modifiers() & Qt::ShiftModifier) ? 1 : 10;

    switch(event->key()) {
    case Qt::Key_Minus:
    case Qt::Key_Underscore:    /* Shifted minus on U.S. keyboards */
    case Qt::Key_O:             /* GTK+ */
        zoomAxes(false);
        break;
    case Qt::Key_Plus:
    case Qt::Key_Equal:         /* Unshifted plus on U.S. keyboards */
    case Qt::Key_I:             /* GTK+ */
        zoomAxes(true);
        break;

    case Qt::Key_X:             /* Zoom X axis only */
        if (event->modifiers() & Qt::ShiftModifier) {
            zoomXAxis(false);   /* upper case X -> Zoom out */
        } else {
            zoomXAxis(true);    /* lower case x -> Zoom in */
        }
        break;
    case Qt::Key_Y:             /* Zoom Y axis only */
        if (event->modifiers() & Qt::ShiftModifier) {
            zoomYAxis(false);   /* upper case Y -> Zoom out */
        } else {
            zoomYAxis(true);    /* lower case y -> Zoom in */
        }
        break;

    case Qt::Key_Right:
    case Qt::Key_L:
        panAxes(pan_pixels, 0);
        break;
    case Qt::Key_Left:
    case Qt::Key_H:
        panAxes(-1 * pan_pixels, 0);
        break;
    case Qt::Key_Up:
    case Qt::Key_K:
        panAxes(0, pan_pixels);
        break;
    case Qt::Key_Down:
    case Qt::Key_J:
        panAxes(0, -1 * pan_pixels);
        break;

    case Qt::Key_PageUp:
        panAxes(0, 20 * pan_pixels);
        break;
    case Qt::Key_PageDown:
        panAxes(0, -20 * pan_pixels);
        break;

    case Qt::Key_Space:
        toggleTracerStyle(false);
        break;

    case Qt::Key_0:
    case Qt::Key_ParenRight:    /* Shifted 0 on U.S. keyboards */
    case Qt::Key_Home:
	case Qt::Key_R:
        resetAxes();
        break;

    case Qt::Key_G:
        on_actionGoToPacket_triggered();
        break;
    case Qt::Key_Z:
        on_actionDragZoom_triggered();
        break;
    }

    WiresharkDialog::keyPressEvent(event);
}

void RadioBearersDialog::zoomAxes(bool in)
{
    QCustomPlot *rp = ui->bearerPlot;
    double h_factor = rp->axisRect()->rangeZoomFactor(Qt::Horizontal);
    double v_factor = rp->axisRect()->rangeZoomFactor(Qt::Vertical);

    if (!in) {
        h_factor = pow(h_factor, -1);
        v_factor = pow(v_factor, -1);
    }

    if (in) {
        // Don't want to zoom in *too* far on y axis.
        if (rp->yAxis->range().size() < 2) {
            return;
        }
    }
    else {
        // Don't want to zoom out *too* far on y axis.
        if (rp->yAxis->range().size() > (36)) {
            return;
        }
    }

    rp->xAxis->scaleRange(h_factor, rp->xAxis->range().center());
    rp->yAxis->scaleRange(v_factor, rp->yAxis->range().center());
    rp->replot(QCustomPlot::rpQueuedReplot);
}

void RadioBearersDialog::zoomXAxis(bool in)
{
    QCustomPlot *rp = ui->bearerPlot;
    double h_factor = rp->axisRect()->rangeZoomFactor(Qt::Horizontal);

    if (!in) {
        h_factor = pow(h_factor, -1);
    }

    rp->xAxis->scaleRange(h_factor, rp->xAxis->range().center());
    rp->replot(QCustomPlot::rpQueuedReplot);
}

void RadioBearersDialog::zoomYAxis(bool in)
{
    QCustomPlot *rp = ui->bearerPlot;
    double v_factor = rp->axisRect()->rangeZoomFactor(Qt::Vertical);

    if (in) {
        // Don't want to zoom in *too* far on y axis.
        if (rp->yAxis->range().size() < 2) {
            return;
        }
    }
    else {
        // Don't want to zoom out *too* far on y axis.
        if (rp->yAxis->range().size() > (36)) {
            return;
        }
    }

    if (!in) {
        v_factor = pow(v_factor, -1);
    }

    rp->yAxis->scaleRange(v_factor, rp->yAxis->range().center());
    rp->replot(QCustomPlot::rpQueuedReplot);
}

void RadioBearersDialog::panAxes(int x_pixels, int y_pixels)
{
    QCustomPlot *rp = ui->bearerPlot;
    double h_pan = 0.0;
    double v_pan = 0.0;

    // Don't scroll up/down beyond max range
    if (((y_pixels > 0) && (rp->yAxis->range().upper > 18)) ||
        ((y_pixels < 0) && (rp->yAxis->range().lower < -18))) {
        return;
    }
    // Don't scroll left beyond 0.  Arguably should be time of first segment.
    if ((x_pixels < 0) && (rp->xAxis->range().lower < 0)) {
        return;
    }

    h_pan = rp->xAxis->range().size() * x_pixels / rp->xAxis->axisRect()->width();
    v_pan = rp->yAxis->range().size() * y_pixels / rp->yAxis->axisRect()->height();

    // The GTK+ version won't pan unless we're zoomed. Should we do the same here?
    if (h_pan) {
        rp->xAxis->moveRange(h_pan);
        rp->replot(QCustomPlot::rpQueuedReplot);
    }
    if (v_pan) {
        rp->yAxis->moveRange(v_pan);
        rp->replot(QCustomPlot::rpQueuedReplot);
    }
}

// Given a selected rect in pixels, work out what this should be in graph units.
// Don't accidentally zoom into a 1x1 rect if you happen to click on the graph
// in zoom mode.
const int min_zoom_pixels_ = 20;
QRectF RadioBearersDialog::getZoomRanges(QRect zoom_rect)
{
    QRectF zoom_ranges = QRectF();

    if (zoom_rect.width() < min_zoom_pixels_ && zoom_rect.height() < min_zoom_pixels_) {
        return zoom_ranges;
    }

    QCustomPlot *rp = ui->bearerPlot;
    QRect zr = zoom_rect.normalized();
    QRect ar = rp->axisRect()->rect();
    if (ar.intersects(zr)) {
        QRect zsr = ar.intersected(zr);
        zoom_ranges.setX(rp->xAxis->range().lower
                         + rp->xAxis->range().size() * (zsr.left() - ar.left()) / ar.width());
        zoom_ranges.setWidth(rp->xAxis->range().size() * zsr.width() / ar.width());

        // QRects grow down
        zoom_ranges.setY(rp->yAxis->range().lower
                         + rp->yAxis->range().size() * (ar.bottom() - zsr.bottom()) / ar.height());
        zoom_ranges.setHeight(rp->yAxis->range().size() * zsr.height() / ar.height());
    }
    return zoom_ranges;
}

void RadioBearersDialog::showContextMenu(const QPoint &pos)
{
    ctx_menu_->popup(ui->bearerPlot->mapToGlobal(pos));
}

void RadioBearersDialog::findPacketNumForCoords(double x, double y)
{
    // Calculate click threshold based on current zoom level
    QCustomPlot *rp = ui->bearerPlot;
    double xThreshold = rp->xAxis->range().size() * 0.02; /* Percentage */
    double yThreshold = rp->yAxis->range().size() * 0.02;

    // Go through graph segments to find closest data point
    for (struct rb_graph *graph_data = plot_.graphs; graph_data != NULL; graph_data = graph_data->next) {
        for (struct rb_segment *seg = graph_data->segments; seg != NULL; seg = seg->next) {
            double dataX = seg->rel_secs + seg->rel_usecs / 1000000.0;
            double dataY = static_cast<double>(seg->lcid);

            // Test if the click coords match the data point (within threshold)
            if (qAbs(dataX - x) < xThreshold && qAbs(dataY - qAbs(y)) < yThreshold) {
                // Found and set the packet num; finish.
                packet_num_ = seg->num;
                return;
            }
        }
    }
}

void RadioBearersDialog::graphClicked(QMouseEvent *event)
{
    QCustomPlot *rp = ui->bearerPlot;

    if (mouse_drags_) {
        if (rp->axisRect()->rect().contains(event->pos())) {
            rp->setCursor(QCursor(Qt::ClosedHandCursor));

            // Get click coords & find the nearest Point
            double x = rp->xAxis->pixelToCoord(event->pos().x());
            double y = rp->yAxis->pixelToCoord(event->pos().y());
            findPacketNumForCoords(x, y);
        }
        on_actionGoToPacket_triggered();
    } else {
        if (!rubber_band_) {
            rubber_band_ = new QRubberBand(QRubberBand::Rectangle, rp);
        }
        rb_origin_ = event->pos();
        rubber_band_->setGeometry(QRect(rb_origin_, QSize()));
        rubber_band_->show();
    }
    rp->setFocus();
}

void RadioBearersDialog::mouseMoved(QMouseEvent *event)
{
    QCustomPlot *rp = ui->bearerPlot;
    Qt::CursorShape shape = Qt::ArrowCursor;

    // Set the cursor shape.
    if (event) {
        if (event->buttons().testFlag(Qt::LeftButton)) {
            if (mouse_drags_) {
                shape = Qt::ClosedHandCursor;
            } else {
                shape = Qt::CrossCursor;
            }
        } else if (rp->axisRect()->rect().contains(event->pos())) {
            if (mouse_drags_) {
                shape = Qt::OpenHandCursor;
            } else {
                shape = Qt::CrossCursor;
            }
        }
        rp->setCursor(QCursor(shape));
    }

    // Trying to let 'hint' grow efficiently.
    QString hint;
    hint.reserve(128);
    hint = "<small><i>";

    if (mouse_drags_) {
        double tr_key = tracer_->position->key();
        struct rb_segment *packet_seg = NULL;
        packet_num_ = 0;

        // XXX If we have multiple packets with the same timestamp tr_key
        // may not return the packet we want. It might be possible to fudge
        // unique keys using nextafter().
        if (event && tracer_->graph() && tracer_->position->axisRect()->rect().contains(event->pos())) {
            packet_seg = time_stamp_map_.value(tr_key, NULL);
        }

        if (!packet_seg) {
            tracer_->setVisible(false);
            // Default hint message:
            hint += "Click on a point to select the packet. </i></small>";
            ui->hintLabel->setText(hint);
            ui->bearerPlot->replot(QCustomPlot::rpQueuedReplot);
            return;
        }

        tracer_->setVisible(true);
        packet_num_ = packet_seg->num;
        tracer_->setGraphKey(ui->bearerPlot->xAxis->pixelToCoord(event->pos().x()));
        rp->replot(QCustomPlot::rpQueuedReplot);

    } else {
        if (event && rubber_band_ && rubber_band_->isVisible()) {
            // Work out zoom based upon selected region (in pixels).
            rubber_band_->setGeometry(QRect(rb_origin_, event->pos()).normalized());
            QRectF zoom_ranges = getZoomRanges(QRect(rb_origin_, event->pos()));
            if (zoom_ranges.width() > 0.0 && zoom_ranges.height() > 0.0) {
                hint += tr("Release to zoom, x = %1 to %2, y = %3 to %4")
                        .arg(zoom_ranges.x())
                        .arg(zoom_ranges.x() + zoom_ranges.width())
                        .arg(zoom_ranges.y())
                        .arg(zoom_ranges.y() + zoom_ranges.height());
            } else {
                hint += tr("Unable to select range.");
            }
        } else {
            hint += tr("Click to select a portion of the graph.");
        }
    }

    hint.append("</i></small>");
    ui->hintLabel->setText(hint);
}

void RadioBearersDialog::mouseReleased(QMouseEvent *event)
{
    QCustomPlot *rp = ui->bearerPlot;
    if (rubber_band_) {
        rubber_band_->hide();
        if (!mouse_drags_) {
            // N.B. work out range to zoom to *before* resetting axes.
            QRectF zoom_ranges = getZoomRanges(QRect(rb_origin_, event->pos()));
            resetAxes();
            if (zoom_ranges.width() > 0.0 && zoom_ranges.height() > 0.0) {
                rp->xAxis->setRangeLower(zoom_ranges.x());
                rp->xAxis->setRangeUpper(zoom_ranges.x() + zoom_ranges.width());
                rp->yAxis->setRangeLower(zoom_ranges.y());
                rp->yAxis->setRangeUpper(zoom_ranges.y() + zoom_ranges.height());
                rp->replot();
            }
        }
    } else if (rp->cursor().shape() == Qt::ClosedHandCursor) {
        rp->setCursor(QCursor(Qt::OpenHandCursor));
    }
}

void RadioBearersDialog::resetAxes()
{
    QCustomPlot *rp = ui->bearerPlot;

    double pixel_pad = 15.0; /* per side */

    rp->rescaleAxes(true);

    QCPRange x_range = rp->xAxis->range();

    double axis_pixels = rp->xAxis->axisRect()->width();
    rp->xAxis->scaleRange((axis_pixels + (pixel_pad * 2)) / axis_pixels, x_range.center());

    axis_pixels = rp->yAxis->axisRect()->height();
    rp->yAxis->scaleRange((axis_pixels + (pixel_pad * 2)) / axis_pixels,
                          rp->yAxis->range().center());

    // N.B. TCP Stream Dialog uses default (rpRefreshHint) - was using QCustomPlot::rpQueuedReplot
    rp->replot();
}

void RadioBearersDialog::on_actionGoToPacket_triggered()
{
    if (cap_file_.capFile() && (packet_num_ > 0)) {
        // Signal to the packetlist which frame we want to show.
        emit goToPacket(packet_num_);
        QString hint = tr("<small><i>Selected packet No. %1.</i></small>")
                            .arg(packet_num_);
        ui->hintLabel->setText(hint);
    }
}

void RadioBearersDialog::on_actionCrosshairs_triggered()
{
    toggleTracerStyle(false);
}

void RadioBearersDialog::toggleTracerStyle(bool force_default)
{
    if (!tracer_->visible() && !force_default) {
        return;
    }

    QPen sp_pen = ui->bearerPlot->graph(0)->pen();
    QCPItemTracer::TracerStyle tstyle = QCPItemTracer::tsCrosshair;
    QPen tr_pen = QPen(tracer_->pen());
    QColor tr_color = sp_pen.color();

    if (force_default || tracer_->style() != QCPItemTracer::tsCircle) {
        tstyle = QCPItemTracer::tsCircle;
        tr_color.setAlphaF(1.0);
        tr_pen.setWidthF(1.5);
    } else {
        tr_color.setAlphaF(0.5);
        tr_pen.setWidthF(1.0);
    }

    tracer_->setStyle(tstyle);
    tr_pen.setColor(tr_color);
    tracer_->setPen(tr_pen);
    ui->bearerPlot->replot();
}

void RadioBearersDialog::on_actionReset_triggered()
{
    resetAxes();
}

void RadioBearersDialog::on_actionZoomIn_triggered()
{
    zoomAxes(true);
}

void RadioBearersDialog::on_actionZoomOut_triggered()
{
    zoomAxes(false);
}

void RadioBearersDialog::on_actionMoveUp10_triggered()
{
    panAxes(0, 10);
}

void RadioBearersDialog::on_actionMoveUp100_triggered()
{
    panAxes(0, 100);
}

void RadioBearersDialog::on_actionMoveLeft10_triggered()
{
    panAxes(-10, 0);
}

void RadioBearersDialog::on_actionMoveRight10_triggered()
{
    panAxes(10, 0);
}

void RadioBearersDialog::on_actionMoveDown10_triggered()
{
    panAxes(0, -10);
}

void RadioBearersDialog::on_actionMoveDown100_triggered()
{
    panAxes(0, -100);
}

void RadioBearersDialog::on_actionMoveUp1_triggered()
{
    panAxes(0, 1);
}

void RadioBearersDialog::on_actionMoveLeft1_triggered()
{
    panAxes(-1, 0);
}

void RadioBearersDialog::on_actionMoveRight1_triggered()
{
    panAxes(1, 0);
}

void RadioBearersDialog::on_actionMoveDown1_triggered()
{
    panAxes(0, -1);
}

// Switch between zoom/drag.
void RadioBearersDialog::on_actionDragZoom_triggered()
{
    if (mouse_drags_) {
        ui->zoomRadioButton->toggle();
    } else {
        ui->dragRadioButton->toggle();
    }
}

void RadioBearersDialog::on_dragRadioButton_toggled(bool checked)
{
    if (checked) {
        mouse_drags_ = true;
    }
    ui->bearerPlot->setInteractions(QCP::iRangeDrag | QCP::iRangeZoom);
}

void RadioBearersDialog::on_zoomRadioButton_toggled(bool checked)
{
    if (checked) mouse_drags_ = false;
    ui->bearerPlot->setInteractions(QCP::Interactions());
}

void RadioBearersDialog::on_resetButton_clicked()
{
    resetAxes();
}

// Prompt for filename/format to save graph to.
// N.B. Copied from lte_rlc_graph_dialog.cpp
void RadioBearersDialog::on_buttonBox_accepted()
{
    QString file_name, extension;
    QDir path(mainApp->openDialogInitialDir());
    QString pdf_filter = tr("Portable Document Format (*.pdf)");
    QString png_filter = tr("Portable Network Graphics (*.png)");
    QString bmp_filter = tr("Windows Bitmap (*.bmp)");
    // Gaze upon my beautiful graph with lossy artifacts!
    QString jpeg_filter = tr("JPEG File Interchange Format (*.jpeg *.jpg)");
    QString filter = QStringLiteral("%1;;%2;;%3;;%4")
            .arg(pdf_filter)
            .arg(png_filter)
            .arg(bmp_filter)
            .arg(jpeg_filter);

    file_name = WiresharkFileDialog::getSaveFileName(this, mainApp->windowTitleString(tr("Save Graph As…")),
                                             path.canonicalPath(), filter, &extension);

    if (file_name.length() > 0) {
        bool save_ok = false;
        if (extension.compare(pdf_filter) == 0) {
            save_ok = ui->bearerPlot->savePdf(file_name);
        } else if (extension.compare(png_filter) == 0) {
            save_ok = ui->bearerPlot->savePng(file_name);
        } else if (extension.compare(bmp_filter) == 0) {
            save_ok = ui->bearerPlot->saveBmp(file_name);
        } else if (extension.compare(jpeg_filter) == 0) {
            save_ok = ui->bearerPlot->saveJpg(file_name);
        }
        // else error dialog?
        if (save_ok) {
            mainApp->setLastOpenDirFromFilename(file_name);
        }
    }
}

