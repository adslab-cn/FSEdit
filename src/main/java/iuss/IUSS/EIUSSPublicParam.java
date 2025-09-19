package iuss.IUSS;

import basic.EQS.EQSPublicParam;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;


public class EIUSSPublicParam {
    private Element g;
    private Integer L;
    private EQSPublicParam eqsPublicParam;

    public Element getG() {
        return g;
    }

    public void setG(Element g) {
        this.g = g;
    }

    public Integer getL() {
        return L;
    }

    public void setL(Integer l) {
        L = l;
    }

    public EQSPublicParam getEqsPublicParam() {
        return eqsPublicParam;
    }

    public void setEqsPublicParam(EQSPublicParam eqsPublicParam) {
        this.eqsPublicParam = eqsPublicParam;
    }

    public int getLen(){
        int len = 0;//eqsPublicParam.getLen1();
        return len;
    }
}
