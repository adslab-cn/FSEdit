package fceds.tabs.DLIN;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;

import java.io.Serializable;

public class NewVector implements Serializable {
    private TupleElement[] elements;

    public NewVector(TupleElement[] elements) {
        this.elements = elements;
    }
    public NewVector(){}

    public Integer getLength(){
        return elements.length;
    }

    public TupleElement get(Integer i){
        return elements[i];
    }
    public NewVector add(final NewVector v) {
        if (elements.length != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        TupleElement[] resultElements = new TupleElement[elements.length];
        for (int i = 0; i < elements.length; i++) {
            resultElements[i] = elements[i].add(v.get(i));
        }
        return new NewVector(resultElements);
    }

    public PairingTupleElement pairInB(final NewVector v,Pairing pairing) {
        if (elements.length != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        if (getLength() != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
        PairingTupleElement result = new PairingTupleElement(pairing.getGT(),tmpe);
            for (int i = 0; i < getLength(); i++) {
                result = result.add( get(i).pair( v.get(i),pairing));
            }

        return result;
    }

    public PairingTupleElement pairInB(NewVector B, Pairing pairing, Boolean isSymmetric) {
        if (getLength() != B.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element[][] tmpe = Matrix.zeroE(pairing.getGT(),3,3);
        PairingTupleElement result = new PairingTupleElement(pairing.getGT(),tmpe);
        if(!isSymmetric){
            for (int i = 0; i < getLength(); i++) {
                result = result.add( this.get(i).pair( B.get(i),pairing));
            }
        }else {
            for (int i = 0; i < getLength(); i++) {
                result = result.add( TupleElement.pair(this.get(i),B.get(i),pairing));
            }
        }
        return result;
    }

    public TupleElement get(int index){
        return elements[index];
    }

    @Override
    public boolean equals(Object obj) {
        NewVector  e = (NewVector) obj;
        if (this.elements.length!= e.elements.length){
            System.out.println("length is not equal");
            return false;
        }
        Boolean res = true;
        for (int i=0;i<this.elements.length;i++){
            if(!this.elements[i].equals(e.elements[i])){
                res = false;
                break;
            }
        }
        return res;
    }
}
