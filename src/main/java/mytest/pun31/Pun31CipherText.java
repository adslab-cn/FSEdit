package mytest.pun31;

import it.unisa.dia.gas.jpbc.Element;
import org.bouncycastle.crypto.CipherParameters;

import java.io.Serializable;
import java.util.*;

public class Pun31CipherText implements CipherParameters, Serializable {
    private transient Element C;
    byte[] CByte;
    private transient Element C0;
    byte[] C0Byte;
    private transient List<Element> Cs1;
    byte[][] Cs1Byte;
    private transient List<Element> Cs2;
    byte[][] Cs2Byte;
    private transient List<Element> Cs3;
    byte[][] Cs3Byte;
    private transient List<Element> Lk1;
    byte[][] Lk1Byte;
    private transient List<Element> Lk2;
    byte[][] Lk2Byte;

    public Element getC() {
        return C;
    }

    public Element getC0() {
        return C0;
    }

    public List<Element> getCs1() {
        return Cs1;
    }

    public List<Element> getCs2() {
        return Cs2;
    }

    public List<Element> getCs3() {
        return Cs3;
    }

    public List<Element> getLk1() {
        return Lk1;
    }

    public List<Element> getLk2() {
        return Lk2;
    }

    public void setC(Element C){
        this.C = C;
        this.CByte = this.C.toBytes();
    }
    public void setC0(Element C0){
        this.C0 = C0;
        this.C0Byte = this.C0.toBytes();
    }
    public void setCs1(List<Element> Cs1){
        this.Cs1 = Cs1;
        this.Cs1Byte = new byte[this.Cs1.size()][];
        for(int i=0;i<this.Cs1.size();i++){
            this.Cs1Byte[i] = this.Cs1.get(i).toBytes();
        }
    }
    public void setCs2(List<Element> Cs2){
        this.Cs2 = Cs2;
        this.Cs2Byte = new byte[this.Cs2.size()][];
        for(int i=0;i<this.Cs2.size();i++){
            this.Cs2Byte[i] = this.Cs2.get(i).toBytes();
        }
    }
    public void setLk1(List<Element> Lk1){
        this.Lk1 = Lk1;
        this.Lk1Byte = new byte[this.Lk1.size()][];
        for(int i=0;i<this.Lk1.size();i++){
            this.Lk1Byte[i] = this.Lk1.get(i).toBytes();
        }
    }
    public void setLk2(List<Element> Lk2){
        this.Lk2 = Lk2;
        this.Lk2Byte = new byte[this.Lk2.size()][];
        for(int i=0;i<this.Lk2.size();i++){
            this.Lk2Byte[i] = this.Lk2.get(i).toBytes();
        }
    }
    public void setCs3(List<Element> Cs3){
        this.Cs3 = Cs3;
        this.Cs3Byte = new byte[this.Cs3.size()][];
        for(int i=0;i<this.Cs3.size();i++){
            this.Cs3Byte[i] = this.Cs3.get(i).toBytes();
        }
    }



    public Integer getBytesLen() {
        Integer len = 0;
        len += this.C.toBytes().length;
        len += this.C0.toBytes().length;
        for (int i = 0; i < this.Cs1.size(); i++) {
            len += this.Cs1.get(i).toBytes().length;
            len += this.Cs2.get(i).toBytes().length;
            len += this.Cs3.get(i).toBytes().length;
        }
        for (int i = 0; i < this.Lk1.size(); i++) {
            len += this.Lk1.get(i).toBytes().length;
            len += this.Lk2.get(i).toBytes().length;
        }
        return len;
    }

    public String toSring() {
        String res = "";
        res += new String(this.getC().toBytes()) + ",";
        res += new String(this.getC0().toBytes()) + ",";
        for (int i = 0; i < this.getCs1().size(); i++) {
            res += new String(this.getCs1().get(i).toBytes()) + ",";
            res += new String(this.getCs2().get(i).toBytes()) + ",";
            res += new String(this.getCs3().get(i).toBytes()) + ",";
        }
        for (int i = 0; i < this.getLk1().size(); i++) {
            res += new String(this.getLk1().get(i).toBytes()) + ",";
            res += new String(this.getLk2().get(i).toBytes()) + ",";
        }
        return res;
    }

}
