package mytest.pass.TOABS;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.Map;


public class TOABSUserPrivateKey implements CipherParameters, Serializable {
    private transient Map<String, Element> di0;//�����Կ
    byte[][] di0Byte;
    private transient Map<String, Element> di1;//�����Կ
    byte[][] di1Byte;
    private transient Element theTa;
    byte[] theTaByte;
    private transient Element d_theTa_0;
    byte[] d_theTa_0Byte;
    private transient Element d_theTa_1;
    byte[] d_theTa_1Byte;

    public Map<String, Element> getDi0() {
        return di0;
    }

    public Map<String, Element> getDi1() {
        return di1;
    }

    public Element getTheTa() {
        return theTa;
    }

    public Element getD_theTa_0() {
        return d_theTa_0;
    }

    public Element getD_theTa_1() {
        return d_theTa_1;
    }

    public TOABSUserPrivateKey(Map<String, Element> di0, Map<String, Element> di1, Element theTa, Element d_theTa_0, Element d_theTa_1) {
        this.di0 = di0;
        this.di0Byte = new byte[this.di0.size()][];
        int i = 0;
        for (String attr : this.di0.keySet()) {
            di0Byte[i++] = this.di0.get(attr).toBytes();
        }
        this.di1 = di1;
        this.di1Byte = new byte[this.di1.size()][];
        i = 0;
        for (String attr : this.di1.keySet()) {
            di1Byte[i++] = this.di1.get(attr).toBytes();
        }
        this.theTa = theTa;
        this.theTaByte = this.theTa.toBytes();
        this.d_theTa_0 = d_theTa_0;
        this.d_theTa_0Byte = this.d_theTa_0.toBytes();
        this.d_theTa_1 = d_theTa_1;
        this.d_theTa_1Byte = this.d_theTa_1.toBytes();

    }
}
