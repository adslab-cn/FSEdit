/*
 * Copyright (c) 2016 Gijs Van Laer
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package fceds.tabs.SubGD;

import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Field;
import it.unisa.dia.gas.jpbc.Pairing;

import java.util.Arrays;
import java.util.stream.Stream;

public class Vector {
    private transient Element[] elements;
    private byte[][] elementsByte;

    public Vector(final Element[] elements) {
        this.elements = elements;
        this.elementsByte = new byte[this.elements.length][];
        for (int i = 0; i < this.elementsByte.length; i++) {
            this.elementsByte[i] = this.elements[i].toBytes();
        }
    }

    public Vector(final Vector... vectors) {
        elements = Stream.of(vectors).map(Vector::getElements).flatMap(Stream::of).toArray(Element[]::new);
    }

    public Vector() {
    }

    public static Vector getZeroVector(final int length, final Field field) {
        final Element zeroElement = field.newZeroElement().getImmutable();
        final Element[] elements = new Element[length];
        Arrays.fill(elements, zeroElement);
        return new Vector(elements);
    }

    public Element[] getElements() {
        return elements;
    }

    public Element get(final int i) {
        return elements[i];
    }

    public Vector add(final Vector v) {
        if (elements.length != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element[] resultElements = new Element[elements.length];
        for (int i = 0; i < elements.length; i++) {
            resultElements[i] = elements[i].add(v.get(i)).getImmutable();
        }
        return new Vector(resultElements);
    }


    public Vector mul(final Vector v) {
        if (elements.length != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element[] resultElements = new Element[elements.length];
        for (int i = 0; i < elements.length; i++) {
            resultElements[i] = elements[i].mul(v.get(i)).getImmutable();
        }
        return new Vector(resultElements);
    }

    public int getLength() {
        return elements.length;
    }

    //used for add group
    public Vector sub(final Vector v) {
        if (elements.length != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element[] resultElements = new Element[elements.length];
        for (int i = 0; i < elements.length; i++) {
            resultElements[i] = elements[i].sub(v.get(i)).getImmutable();
        }
        return new Vector(resultElements);
    }

    //used for add group
    public Element pair(final Vector v, final Pairing pairing) {
        if (getLength() != 0 && v.getLength() != 0 && getLength() != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element result = pairing.getGT().newZeroElement().getImmutable();
        if (v.getLength() != 0) {
            for (int i = 0; i < getLength(); i++) {
                result = result.add(pairing.pairing(get(i), v.get(i))).getImmutable();
            }
        }
        return result.getImmutable();
    }

    public Element mul_subGD(Vector v, Pairing pairing) {
        if (getLength() != 0 && v.getLength() != 0 && getLength() != v.getLength()) {
            throw new IllegalArgumentException("Illegal vector dimensions.");
        }
        Element result = pairing.getZr().newZeroElement().getImmutable();
        if (v.getLength() != 0) {
            for (int i = 0; i < getLength(); i++) {
                result = result.add( get(i).mulZn(v.get(i)) ).getImmutable();
            }
        }
        return result.getImmutable();
    }

    public Vector mulZn_subGD(Element v, Pairing pairing) {
        Element[] resultElements = new Element[elements.length];
        for (int i = 0; i < getLength(); i++) {
            resultElements[i] = v.mulZn(get(i)).getImmutable();
        }

        return new Vector(resultElements);
    }

    public void set(final int i, final Element element) {
        elements[i] = element;
    }

    public static Vector random(Field field, int m) {
        if (m == 0) {
            return null;
        }
        Element[] elements = new Element[m];
        for (int i = 0; i < m; i++)
            elements[i] = field.newRandomElement().getImmutable();
        return new Vector(elements);
    }

//    public Vector splice(Vector v){
//        Element[] res = new Element[elements.length+ v.elements.length];
//        Element[] result=java.util.Arrays.copyOf(elements,res.length);
//        //使result数组长度为10，并将A数组拷贝至新数组，此时result数组与原数组不是同一块内存，原来的内存还是5个元素，result的是扩容后的空间
//
//    }

    @Override
    public boolean equals(final Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        final Vector vector = (Vector) o;
        return Arrays.equals(elements, vector.elements);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(elements);
    }

    @Override
    public String toString() {
        return "Vector{" +
                "elements=" + Arrays.toString(elements) +
                '}';
    }
}

 