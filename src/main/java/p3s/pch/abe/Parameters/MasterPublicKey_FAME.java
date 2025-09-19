package p3s.pch.abe.Parameters;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.io.Serializable;
import java.util.ArrayList;

/**
 *  mkp←（g2,q1←g2_a1，q2,T1,T2,H3,H4,(KGen,Een,Des)）
 *
 */

public class MasterPublicKey_FAME implements Serializable {
    transient Element g2;
    byte[] g2Byte ;
    transient ArrayList<Element> Q;
    byte[][] QByte  ;
    transient ArrayList<Element> T;
    byte[][] TByte ;
    transient Pairing pairing;
/*
    transient String H_3;
    transient String H_4;
    transient ArrayList<String> scheme ;
*/
    public MasterPublicKey_FAME(Element g2, ArrayList<Element> q, ArrayList<Element> t, Pairing pairing) {
        this.g2 = g2;
        this.Q = q;
        this.T = t;
        this.pairing = pairing;
        g2Byte = this.g2.toBytes();
        this.QByte= new byte[Q.size()][] ;
        this.TByte= new byte[T.size()][] ;
        for(int i= 0;i<Q.size();i++){
            this.QByte[i]=Q.get(i).toBytes();
        }
        for(int i= 0;i<T.size();i++){
            this.TByte[i]=T.get(i).toBytes();
        }
    }

    public Element getG2() {
        return g2;
    }

    public ArrayList<Element> getQ() {
        return Q;
    }

    public ArrayList<Element> getT() {
        return T;
    }

    public Pairing getPairing() {
        return pairing;
    }
/*
    public String getH_3() {
        return H_3;
    }

    public String getH_4() {
        return H_4;
    }

    public ArrayList<String> getScheme() {
        return scheme;
    }
*/

    public int getLen(){
        int len = g2Byte.length;
        for(int i=0;i<QByte.length;i++){
            len+=QByte[i].length;
        }
        for (int i=0;i<TByte.length;i++){
            len+=TByte[i].length;
        }
        return len;
    }
}
