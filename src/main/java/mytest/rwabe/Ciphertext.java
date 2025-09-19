package mytest.rwabe;

import it.unisa.dia.gas.jpbc.Element;

import java.util.Map;

public class Ciphertext {
    public String accessPolicy;
    public Element C,C0;
    public Map<String, Element> Cs1,Cs2,Cs3;
    public Ciphertext(Element C,Element C0,Map<String, Element> Cs1,Map<String, Element> Cs2,Map<String, Element> Cs3,String accessPolicy){
        this.accessPolicy = accessPolicy;
        this.C = C;
        this.C0 = C0;
        this.Cs1 = Cs1;
        this.Cs2 = Cs2;
        this.Cs3 = Cs3;
    }
}
