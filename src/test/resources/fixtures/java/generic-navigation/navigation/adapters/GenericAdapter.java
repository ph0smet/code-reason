package navigation.adapters;

import navigation.tree.OutputTree;

public abstract class GenericAdapter<T> {
    public abstract void write(T value);

    public final String format(T value) {
        write(value);
        return new OutputTree().get();
    }

    public final String ambiguous(T value) {
        return "generic";
    }

    public final String ambiguous(String value) {
        return "string";
    }

    public String virtual(T value) {
        return "virtual";
    }
}
