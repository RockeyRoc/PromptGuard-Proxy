package com.promptguard.ui;

import com.promptguard.model.CapturedPacket;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;

/**
 * 抓包列表数据模型（Swing MVC 模式核心：数据与 JTable 视图解耦）。
 */
public class PacketTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {"#", "时间", "类型", "方法", "目标地址", "状态", "安全态势"};
    private final List<CapturedPacket> packets = new ArrayList<>();

    public void addPacket(CapturedPacket packet) {
        int row = packets.size();
        packets.add(packet);
        fireTableRowsInserted(row, row);
    }

    public void clear() {
        packets.clear();
        fireTableDataChanged();
    }

    public CapturedPacket getPacketAt(int row) {
        if (row < 0 || row >= packets.size()) {
            return null;
        }
        return packets.get(row);
    }

    public List<CapturedPacket> getAllPackets() {
        return List.copyOf(packets);
    }

    @Override
    public int getRowCount() {
        return packets.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        CapturedPacket p = packets.get(rowIndex);
        return switch (columnIndex) {
            case 0 -> rowIndex + 1;
            case 1 -> p.timestamp();
            case 2 -> p.trafficType();
            case 3 -> p.method();
            case 4 -> p.targetUrl();
            case 5 -> p.statusCode();
            case 6 -> p.riskSummary();
            default -> "";
        };
    }
}
