package mytest.pun31;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.Map;

public class Pun31UserPrivateKey implements CipherParameters, Serializable {
    private transient Element D0;
    byte[] D0Byte;
    private transient Element D1;
    byte[] D1Byte;
    private transient Map<String, Element> Ds2;
    byte[][] Ds2Byte;
    private transient Map<String, Element> Ds3;
    byte[][] Ds3Byte;
    private Pun31PunctureKey sk1;

    private transient String[] userAttrs;

    public Element getD0() {
        return D0;
    }

    public Element getD1() {
        return D1;
    }

    public Map<String, Element> getDs2() {
        return Ds2;
    }

    public Map<String, Element> getDs3() {
        return Ds3;
    }

    public Pun31PunctureKey getSk1() {
        return sk1;
    }

    public void setSk1(Pun31PunctureKey sk1) {
        this.sk1 = sk1;
    }

    public String[] getUserAttrs() {
        return userAttrs;
    }

    public void setUserAttrs(String[] userAttrs) {
        this.userAttrs = userAttrs;
    }

    public void setD0(Element D0) {
        this.D0 = D0;
        this.D0Byte = this.D0.toBytes();
    }

    public void setD1(Element D1) {
        this.D1 = D1;
        this.D1Byte = this.D1.toBytes();
    }

    public void setDs2(Map<String, Element> Ds2) {
        this.Ds2 = Ds2;
        this.Ds2Byte = new byte[this.Ds2.size()][];
        int i = 0;
        for (String attr : this.Ds2.keySet()) {
            this.Ds2Byte[i++] = this.Ds2.get(attr).toBytes();
        }
    }

    public void setDs3(Map<String, Element> Ds3) {
        this.Ds3 = Ds3;
        this.Ds3Byte = new byte[this.Ds3.size()][];
        int i = 0;
        for (String attr : this.Ds3.keySet()) {
            this.Ds3Byte[i++] = this.Ds3.get(attr).toBytes();
        }
    }


    public Integer getBytesLen() {
        Integer len = 0;
        len += this.D0.toBytes().length;
        len += this.D1.toBytes().length;
        for (int i = 0; i < userAttrs.length; i++) {
            len += this.Ds2.get(userAttrs[i]).toBytes().length;
            len += this.Ds3.get(userAttrs[i]).toBytes().length;
        }
        len += sk1.getBytesLen();
        return len;
    }
}
