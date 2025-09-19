package mytest.pass;

import basic.EQS.EQSSignature;
import it.unisa.dia.gas.jpbc.Element;
import mytest.pun31.Pun31CipherText;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.List;


public class TempPASSSignature implements Serializable {
    private EQSSignature u;
    private EQSSignature n;
    private transient List<Element> Zi;
    byte[][] ZiByte;
    private transient ArrayList<Element> Xi;//EQS签名消息
    byte[][] XiByte;
    private transient ArrayList<Element> Yi;
    byte[][] YiByte;
    private Pun31CipherText C;
    private transient List<byte[]> messageByte1;
    byte[][] messageByte2;

    public EQSSignature getU() {
        return u;
    }

    public void setU(EQSSignature u) {
        this.u = u;
    }

    public EQSSignature getN() {
        return n;
    }

    public void setN(EQSSignature n) {
        this.n = n;
    }

    public List<Element> getZi() {
        return Zi;
    }

    public ArrayList<Element> getXi() {
        return Xi;
    }

    public ArrayList<Element> getYi() {
        return Yi;
    }

    public Pun31CipherText getC() {
        return C;
    }

    public void setC(Pun31CipherText c) {
        C = c;
    }

    public void setZi(List<Element> Zi) {
        this.Zi = Zi;
        this.ZiByte = new byte[this.Zi.size()][];
        for (int i = 0; i < this.Zi.size(); i++) {
            this.ZiByte[i] = this.Zi.get(i).toBytes();
        }
    }

    public void setXi(ArrayList<Element> Xi) {
        this.Xi = Xi;
        this.XiByte = new byte[this.Xi.size()][];
        for (int i = 0; i < this.Xi.size(); i++) {
            this.XiByte[i] = this.Xi.get(i).toBytes();
        }
    }

    public void setYi(ArrayList<Element> Yi) {
        this.Yi = Yi;
        this.YiByte = new byte[this.Yi.size()][];
        for (int i = 0; i < this.Yi.size(); i++) {
            this.YiByte[i] = this.Yi.get(i).toBytes();
        }
    }
    public void setMessageByte1(List<byte[]> messageByte1) {
        this.messageByte1 = messageByte1;
        this.messageByte2 = new byte[this.messageByte1.size()][];
        for (int i = 0; i < this.messageByte1.size(); i++) {
            this.messageByte2[i] = this.messageByte1.get(i);
        }
    }

}
