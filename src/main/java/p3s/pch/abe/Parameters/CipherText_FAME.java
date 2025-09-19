package p3s.pch.abe.Parameters;

import it.unisa.dia.gas.jpbc.Element;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Map;

public class CipherText_FAME implements Serializable {
    protected transient String policy_str;
    byte[] policy_strByte;
    protected transient ArrayList<Element> CT_0;
    byte[] CT_0Byte;
    protected transient Map<String, ArrayList<Element>> CT;
    byte[] CTByte;
    protected transient Element CTp;
    byte[] CTpByte;
    protected byte[] aesBuf;

    public String getPolicy_str() {
        return policy_str;
    }

    public ArrayList<Element> getCT_0() {
        return CT_0;
    }

    public Map<String, ArrayList<Element>> getCT() {
        return CT;
    }

    public Element getCTp() {
        return CTp;
    }

    public byte[] getAesBuf() {
        return aesBuf;
    }

    public CipherText_FAME(String policy_str, ArrayList<Element> CT_0, Map<String, ArrayList<Element>> CT, Element CTp, byte[] aesBuf) {
        this.policy_str = policy_str;
        policy_strByte = this.policy_str.getBytes();
        this.CT_0 = CT_0;
        CT_0Byte = this.CT_0.toString().getBytes();
        this.CT = CT;
        CTByte = this.CT.toString().getBytes();
        this.CTp = CTp;
        CTpByte = this.CTp.toBytes();
        this.aesBuf = aesBuf;
    }
}
